import { NextResponse } from 'next/server'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { callRoute } from '../../../../../__tests__/setup/route-test'

const m = vi.hoisted(() => ({
  session: vi.fn(),
  tenant: vi.fn(),
  hasFeature: vi.fn(),
  checkPermission: vi.fn(),
  rbacScope: vi.fn(),
  infra: vi.fn(),
  connections: vi.fn(),
  orchestrator: vi.fn(),
  pveFetch: vi.fn(),
  getSetting: vi.fn(),
  audit: vi.fn(),
  tenantPrismaFor: vi.fn(),
  db: {
    slaPolicy: { count: vi.fn(), findMany: vi.fn(), findFirst: vi.fn(), create: vi.fn() },
  },
}))

vi.mock('next-auth', () => ({ getServerSession: () => m.session() }))
vi.mock('@/lib/auth/config', () => ({ authOptions: {} }))
vi.mock('@/lib/auth/requireEnterprise', () => ({ hasServerFeature: (id: string) => m.hasFeature(id) }))
vi.mock('@/lib/tenant', () => ({
  DEFAULT_TENANT_ID: 'default',
  getCurrentTenantId: () => m.tenant(),
  getTenantPrisma: (id: string) => { m.tenantPrismaFor(id); return m.db },
}))
vi.mock('@/lib/rbac', () => ({
  PERMISSIONS: { CONNECTION_VIEW: 'connection.view', ALERTS_MANAGE: 'alerts.manage', ADMIN_SETTINGS: 'admin.settings' },
  checkPermission: (...a: unknown[]) => m.checkPermission(...a),
  getCurrentRbacInfraScope: (...a: unknown[]) => m.rbacScope(...a),
}))
vi.mock('@/lib/tenant/infraScope', async orig => ({
  ...(await orig<typeof import('@/lib/tenant/infraScope')>()),
  getTenantInfrastructureScope: (...a: unknown[]) => m.infra(...a),
}))
vi.mock('@/lib/db/prisma', () => ({ prisma: { connection: { findMany: (...a: unknown[]) => m.connections(...a) } } }))
vi.mock('@/lib/orchestrator/client', async orig => ({
  ...(await orig<typeof import('@/lib/orchestrator/client')>()),
  orchestratorFetch: (...a: unknown[]) => m.orchestrator(...a),
}))
vi.mock('@/lib/connections/getConnection', () => ({ getConnectionById: async (id: string) => ({ id }) }))
vi.mock('@/lib/proxmox/client', () => ({ pveFetch: (...a: unknown[]) => m.pveFetch(...a) }))
vi.mock('@/lib/db/settings', () => ({ getSetting: (...a: unknown[]) => m.getSetting(...a), setSetting: vi.fn() }))
vi.mock('@/lib/audit', async () => {
  const { markAuditExplicit } = await vi.importActual<typeof import('@/lib/audit/scope')>('@/lib/audit/scope')
  return { audit: (...a: unknown[]) => { markAuditExplicit(); return m.audit(...a) } }
})

import { GET } from './route'

const CREATED = new Date('2026-10-01T00:00:00Z')
const row = (id: string, name: string) => ({
  id, tenantId: 'default', name, target: 99.9, guests: [], tags: ['prod'], pools: [], enabled: true,
  createdBy: 'ops@lab', createdAt: CREATED, updatedAt: CREATED,
})
const SUMMARY = { up_seconds: 100, down_seconds: 0, unobserved_seconds: 0, availability: 100, coverage: 100, below_target: 0, budget: { allowed_seconds: 1, used_seconds: 0, remaining_seconds: 1 } }
const BODY = { name: 'Prod web', target: 99.95, guests: [{ connectionId: 'c1', vmid: 100 }], tags: ['web'] }
const forbidden = () => NextResponse.json({ error: 'Permission denied' }, { status: 403 })

function asIaas() {
  m.session.mockResolvedValue({ user: { id: 'u2', email: 'acme@x', tenantId: 'acme' } })
  m.tenant.mockResolvedValue('acme')
  m.infra.mockResolvedValue({ kind: 'iaas', vdcScope: {
    connectionIds: new Set(['c1']), nodesByConnection: new Map([['c1', new Set(['pve1'])]]), poolsByConnection: new Map([['c1', new Set(['acme'])]]),
  } })
}

// A tenant that owns whole connections: c1 is its own, c2 is not.
function asMsp() {
  m.session.mockResolvedValue({ user: { id: 'u2', email: 'acme@x', tenantId: 'acme' } })
  m.tenant.mockResolvedValue('acme')
  m.infra.mockResolvedValue({ kind: 'msp', connectionIds: new Set(['c1']) })
}

let measured: string[]

const guestResult = (connection_id: string, vmid: number) => ({ ref: { connection_id, kind: 'guest', vmid } })

beforeEach(() => {
  vi.clearAllMocks()
  vi.spyOn(console, 'error').mockImplementation(() => {})
  m.session.mockResolvedValue({ user: { id: 'u1', email: 'ops@lab', tenantId: 'default' } })
  m.tenant.mockResolvedValue('default')
  m.hasFeature.mockResolvedValue(true)
  m.checkPermission.mockResolvedValue(null)
  m.rbacScope.mockResolvedValue(null)
  m.infra.mockResolvedValue({ kind: 'provider' })
  m.connections.mockImplementation(async ({ where }: any) => ['c1', 'c2'].filter(id => !where.id || where.id.in.includes(id)).map(id => ({ id })))
  measured = ['c1', 'c2']
  m.orchestrator.mockImplementation(async (path: string, opts: any) => (path === '/availability/settings'
    ? { retention_days: 400, connection_ids: measured }
    : { results: [guestResult('c1', 100), guestResult('c2', 300)], summary: { ...SUMMARY, policy: opts.body.policy_id } }))
  m.pveFetch.mockResolvedValue([
    { type: 'qemu', vmid: 100, node: 'pve1', pool: 'acme' },
    { type: 'qemu', vmid: 200, node: 'pve1', pool: 'other-tenant' },
    { type: 'qemu', vmid: 300, node: 'pve9', pool: 'acme' },
  ])
  m.getSetting.mockResolvedValue(99.5)
  m.audit.mockResolvedValue('a1')
  m.db.slaPolicy.count.mockResolvedValue(2)
  m.db.slaPolicy.findMany.mockResolvedValue([row('p1', 'Prod'), row('p2', 'Stage')])
  m.db.slaPolicy.findFirst.mockResolvedValue(null)
  m.db.slaPolicy.create.mockImplementation(async ({ data }: any) => ({ ...row('p3', data.name), ...data }))
})

describe('GET /sla/policies', () => {
  it('one page with a summary per policy, one query each, in the tenant', async () => {
    const res = await callRoute(GET as any, { searchParams: { period: '7d', page: '2' } })
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(m.tenantPrismaFor).toHaveBeenCalledWith('default')
    expect(m.db.slaPolicy.findMany).toHaveBeenCalledWith(expect.objectContaining({ skip: 20, take: 20 }))
    expect(body).toMatchObject({ total: 2, page: 2, pageSize: 20, period: '7d', defaultTarget: 99.5 })
    expect(body.data.map((p: any) => [p.id, p.summary.policy, p.guestCount])).toEqual([['p1', 'p1', 2], ['p2', 'p2', 2]])
    expect(body.data[0]).not.toHaveProperty('tenantId')
    const bodies = m.orchestrator.mock.calls
      .filter(([path]: any) => path === '/availability/query')
      .map(([path, opts]: any) => [path, opts.body.policy_id, opts.body.slot_seconds, opts.body.scope])
    expect(bodies).toEqual([['/availability/query', 'p1', 600, null], ['/availability/query', 'p2', 600, null]])
  })

  it('counts the guests of each policy on a connection the registry does not measure', async () => {
    measured = ['c1']
    const body = await (await callRoute(GET as any)).json()
    expect(body.data.map((p: any) => [p.id, p.guestCount, p.unmeasuredGuests])).toEqual([['p1', 2, 1], ['p2', 2, 1]])
  })

  it('a policy deleted meanwhile keeps its row without a summary', async () => {
    m.orchestrator.mockImplementation(async (p: string, opts: any) => {
      if (p === '/availability/settings') return { connection_ids: measured }
      if (opts.body.policy_id === 'p2') throw new Error('Orchestrator 404: {"error":"policy_not_found"}')
      return { results: [], summary: SUMMARY }
    })
    const body = await (await callRoute(GET as any)).json()
    expect(body.data[1]).toMatchObject({ id: 'p2', summary: null, guestCount: 0 })
  })

  it('400 invalid_page for a page out of 1..10000', async () => {
    for (const page of ['1e20', '-1', '0', '10001', '2.5']) {
      const res = await callRoute(GET as any, { searchParams: { page } })
      expect(res.status).toBe(400)
      expect(await res.json()).toEqual({ error: 'invalid_page' })
    }
    expect(m.db.slaPolicy.findMany).not.toHaveBeenCalled()
    expect((await callRoute(GET as any, { searchParams: { page: '10000' } })).status).toBe(200)
  })

  it('503 when the orchestrator is out of reach', async () => {
    m.orchestrator.mockRejectedValue(Object.assign(new Error('Orchestrator unavailable'), { code: 'ORCHESTRATOR_UNAVAILABLE' }))
    const res = await callRoute(GET as any)
    expect(res.status).toBe(503)
    expect(await res.json()).toEqual({ error: 'orchestrator_unavailable' })
  })

  it('403 without sla_monitoring, before any read', async () => {
    m.hasFeature.mockResolvedValue(false)
    const res = await callRoute(GET as any)
    expect(res.status).toBe(403)
    expect(await res.json()).toEqual({ error: 'feature_required', feature: 'sla_monitoring' })
    expect(m.db.slaPolicy.findMany).not.toHaveBeenCalled()
  })
})

describe('GET /sla/policies?fields=names', () => {
  it('lists every policy of the tenant by name without calling the orchestrator', async () => {
    const res = await callRoute(GET as any, { searchParams: { fields: 'names' } })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ items: [{ id: 'p1', name: 'Prod', enabled: true }, { id: 'p2', name: 'Stage', enabled: true }] })
    expect(m.tenantPrismaFor).toHaveBeenCalledWith('default')
    expect(m.db.slaPolicy.findMany).toHaveBeenCalledWith(expect.objectContaining({ orderBy: [{ name: 'asc' }, { id: 'asc' }], take: 1000 }))
    expect(m.db.slaPolicy.findMany.mock.calls[0][0]).not.toHaveProperty('skip')
    expect(m.orchestrator).not.toHaveBeenCalled()
  })

  it('reads the policies of the caller tenant only', async () => {
    asMsp()
    await callRoute(GET as any, { searchParams: { fields: 'names' } })
    expect(m.tenantPrismaFor).toHaveBeenCalledWith('acme')
    expect(m.tenantPrismaFor).not.toHaveBeenCalledWith('default')
  })

  it('403 without sla_monitoring, before any read', async () => {
    m.hasFeature.mockResolvedValue(false)
    const res = await callRoute(GET as any, { searchParams: { fields: 'names' } })
    expect(res.status).toBe(403)
    expect(m.db.slaPolicy.findMany).not.toHaveBeenCalled()
  })

  it('400 invalid_fields for another value', async () => {
    const res = await callRoute(GET as any, { searchParams: { fields: 'all' } })
    expect(res.status).toBe(400)
    expect(await res.json()).toEqual({ error: 'invalid_fields' })
  })
})
