import { beforeEach, describe, expect, it, vi } from "vitest"

import { callRoute } from "@/__tests__/setup/route-test"

// roadmap#189: the connection routes the tenant screens need answer an IaaS
// tenant with its own share of the provider cluster, through the real gate
// (lib/tenant/iaasGuard) and the views of ./iaasView. The provider keeps
// the full answer.
const h = vi.hoisted(() => ({
  getPrincipal: vi.fn(),
  scope: vi.fn(),
  pveFetch: vi.fn(),
  guestGuard: vi.fn(),
  sdnOwnVnets: vi.fn(),
}))

vi.mock("@/lib/auth/principal", () => ({
  getPrincipal: (...a: any[]) => h.getPrincipal(...a),
  rejectionToResponse: (r: any) => new Response(JSON.stringify(r?.body ?? {}), { status: r?.status ?? 401 }),
}))
vi.mock("@/lib/tenant/infraScope", async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  getTenantInfrastructureScope: (...a: any[]) => h.scope(...a),
}))
vi.mock("@/lib/tenant", async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  userHasAccessToTenant: async () => true,
  getCurrentTenantId: async () => "tenant-x",
  getSessionPrisma: async () => new Proxy({}, { get: () => new Proxy({}, { get: () => async () => [] }) }),
}))
vi.mock("@/lib/db/prisma", () => ({
  prisma: new Proxy({}, { get: (_t, model) => new Proxy({}, { get: () => async () => (String(model) === "tenant" ? { enabled: true } : []) }) }),
}))
vi.mock("@/lib/rbac", async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  checkPermission: async () => null,
  getCurrentRbacInfraScope: async () => null,
  getRBACContext: async () => ({ userId: "u1", tenantId: "tenant-x", isAdmin: false }),
  hasPermission: async () => true,
  guestPerimeterAllows: async () => true,
}))
vi.mock("@/lib/connections/getConnection", async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  getConnectionById: async (id: string) => ({ id, name: "PVE-PROD", baseUrl: "https://10.0.0.1:8006", apiToken: "t", tenantId: "default" }),
}))
vi.mock("@/lib/proxmox/client", async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  pveFetch: (...a: any[]) => h.pveFetch(...a),
}))
vi.mock("@/lib/vdc/guestGuard", async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  guardSessionGuest: (...a: any[]) => h.guestGuard(...a),
}))
vi.mock("@/lib/vdc/sdnReadScope", async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  sdnOwnVnets: (...a: any[]) => h.sdnOwnVnets(...a),
}))
vi.mock("@/lib/storage/storageVisibility", () => ({
  resolveStorageCaller: async () => ({ allowed: true }),
  storageVisibilityFilter: async () => () => true,
}))
vi.mock("@/lib/ceph/tenantGuard", () => ({ cephAllowedForCaller: async () => false }))
vi.mock("@/lib/audit/withAudit", () => ({ withAudit: (_o: unknown, handler: unknown) => handler }))
vi.mock("@/lib/api-tokens/routeGuard", () => ({ withPublicApiGuard: (_id: unknown, handler: unknown) => handler }))

const IAAS = { ok: true, principal: { kind: "session", userId: "u1", tenantId: "tenant-iaas", connectionIds: null } }
const PROVIDER = { ok: true, principal: { kind: "session", userId: "u1", tenantId: "default", connectionIds: null } }
const VDC = {
  connectionIds: new Set(["c1"]),
  pbsConnectionIds: new Set<string>(),
  nodesByConnection: new Map([["c1", new Set(["pve2"])]]),
  poolsByConnection: new Map([["c1", new Set(["vdc-acme"])]]),
}

const PVE: Record<string, unknown> = {
  "/nodes": [
    { node: "pve1", status: "online", maxcpu: 8, ssl_fingerprint: "F1" },
    { node: "pve2", status: "online", maxcpu: 8, ssl_fingerprint: "F2", level: "c" },
  ],
  "/nodes/pve2/status": { cpuinfo: { cpus: 8, cores: 8, sockets: 1, model: "Xeon" }, pveversion: "pve-manager/9.2", kversion: "Linux 7", memory: { total: 2, used: 1 } },
  "/cluster/options": { "tag-style": "shape=circle", keyboard: "fr", "allowed-tags": ["acme", "globex"] },
  "/pools": [{ poolid: "vdc-acme", comment: "a" }, { poolid: "vdc-globex", comment: "g" }, { poolid: "docs" }],
  "/cluster/mapping/pci": [{ id: "gpu", map: ["node=pve2,path=0000:01:00.0"] }, { id: "pve1-only", map: ["node=pve1,path=0000:02:00.0"] }],
  "/cluster/sdn/zones?pending=1": [{ zone: "z1", type: "vxlan", peers: "10.0.0.1,10.0.0.2" }],
  "/cluster/sdn/vnets?pending=1": [{ vnet: "v1", zone: "z1" }],
}

const iaas = () => {
  h.getPrincipal.mockResolvedValue(IAAS)
  h.scope.mockResolvedValue({ kind: "iaas", vdcScope: VDC })
}
const provider = () => {
  h.getPrincipal.mockResolvedValue(PROVIDER)
  h.scope.mockResolvedValue({ kind: "provider" })
}

beforeEach(() => {
  vi.clearAllMocks()
  ;(globalThis as any).__proxcenter_nodes_response_cache__ = new Map()
  h.guestGuard.mockResolvedValue(null)
  h.sdnOwnVnets.mockResolvedValue(null)
  h.pveFetch.mockImplementation(async (_c: unknown, path: string) => {
    if (path.endsWith("/network")) return [{ iface: "vmbr0", type: "bridge", address: "10.0.0.2", gateway: "10.0.0.254" }]
    if (path.includes("rrddata")) return [{ time: 1, cpu: 0.1 }]
    if (path.startsWith("/cluster/resources")) return []
    return PVE[path] ?? []
  })
})

const get = async (load: () => Promise<any>, params: Record<string, string>, searchParams?: Record<string, string>) => {
  const mod = await load()
  const res = await callRoute(mod.GET, { method: "GET", params, searchParams })
  return { status: res.status, body: await res.json() }
}

describe("/sdn/zones", () => {
  it("a vDC tenant gets its zones without the VXLAN peers; the provider keeps them", async () => {
    const load = () => import("@/app/api/v1/connections/[id]/sdn/zones/route")
    h.sdnOwnVnets.mockResolvedValue(new Set(["v1"]))
    expect((await get(load, { id: "c1" })).body.data.zones).toEqual([{ zone: "z1", type: "vxlan" }])
    h.sdnOwnVnets.mockResolvedValue(null)
    expect((await get(load, { id: "c1" })).body.data.zones).toEqual(PVE["/cluster/sdn/zones?pending=1"])
  })
})
