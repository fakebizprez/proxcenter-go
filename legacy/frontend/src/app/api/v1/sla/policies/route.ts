// GET  /api/v1/sla/policies?period=30d&page=1   one page of the tenant's policies, each with its summary
// GET  /api/v1/sla/policies?fields=names        every policy as { id, name, enabled }, no summary, no orchestrator call
//
// Creating a policy is in Go. This read stays until Phase 3, because it shows
// figures of the orchestrator.

import { NextResponse } from 'next/server'

import { requireSlaRead } from '@/lib/availability/guard'
import { availabilityErrorResponse, codeResponse, getMeasuredConnections, upstreamStatus } from '@/lib/availability/orchestrator'
import { parsePeriod, periodBounds } from '@/lib/availability/period'
import {
  evaluatePolicy,
  PAGE_SIZE,
  policyView,
} from '@/lib/availability/policies'
import { getDefaultTarget } from '@/lib/availability/settings'
import type { QueryResponse } from '@/lib/availability/types'
import { parsePage } from '@/lib/availability/validate'
import { getTenantPrisma } from '@/lib/tenant'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

/** Most policies the names mode returns. */
const NAMES_MAX = 1000

export async function GET(request: Request) {
  try {
    const access = await requireSlaRead()
    if (access.denied) return access.denied

    const params = new URL(request.url).searchParams

    // The light mode of the pickers: names only, so no evaluation is asked of
    // the orchestrator. Bounded, not paged.
    const fields = params.get('fields')
    if (fields !== null) {
      if (fields !== 'names') return codeResponse('invalid_fields', 400)
      const named = await getTenantPrisma(access.tenantId).slaPolicy.findMany({
        orderBy: [{ name: 'asc' }, { id: 'asc' }],
        take: NAMES_MAX,
        select: { id: true, name: true, enabled: true },
      })
      return NextResponse.json({ items: named.map(p => ({ id: p.id, name: p.name, enabled: p.enabled })) })
    }

    const period = parsePeriod(params.get('period'), '30d')
    if (period === null) return codeResponse('invalid_period', 400)
    const page = parsePage(params.get('page'))
    if (page === null) return codeResponse('invalid_page', 400)

    const db = getTenantPrisma(access.tenantId)
    const [total, rows, defaultTarget] = await Promise.all([
      db.slaPolicy.count(),
      db.slaPolicy.findMany({ orderBy: [{ name: 'asc' }, { id: 'asc' }], skip: (page - 1) * PAGE_SIZE, take: PAGE_SIZE }),
      getDefaultTarget(),
    ])

    const now = new Date()
    // The guests of a connection left out of the registry have no figure: each row counts them.
    const measured = new Set(rows.length === 0 ? [] : await getMeasuredConnections())
    // One query per policy of the page (20 at most), in parallel. A policy
    // deleted meanwhile answers 404: its row keeps no summary.
    const evaluations = await Promise.all(rows.map(row =>
      evaluatePolicy({ tenantId: access.tenantId, scope: access.scope }, row.id, period, now).catch((e: unknown): QueryResponse | null => {
        if (upstreamStatus(e) === 404) return null
        throw e
      })))

    const { from, to } = periodBounds(period, now)
    return NextResponse.json({
      data: rows.map((row, i) => ({
        ...policyView(row),
        summary: evaluations[i]?.summary ?? null,
        guestCount: evaluations[i]?.results.length ?? 0,
        unmeasuredGuests: evaluations[i]?.results.filter(r => !measured.has(r.ref.connection_id)).length ?? 0,
      })),
      total,
      page,
      pageSize: PAGE_SIZE,
      period,
      from,
      to,
      defaultTarget,
    })
  } catch (e) {
    return availabilityErrorResponse(e, 'list policies')
  }
}
