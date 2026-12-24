// Writes node.json, what the Node code says about scopes, the allowlist, path
// matching and token hashes. Run it in legacy/frontend:
//
//	APP_SECRET=unit-secret node --import tsx ../../backend/apitoken/testdata/export.ts
import { writeFileSync } from "node:fs"

import * as allowlist from "../../../legacy/frontend/src/lib/api-tokens/allowlist"
import * as scopes from "../../../legacy/frontend/src/lib/api-tokens/scopes"
import { extractTokenPrefix, hashApiToken } from "../../../legacy/frontend/src/lib/api-tokens/tokenCrypto"

const METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "get"]

// The fields that only document an entry stay out: they belong to openapi.ts.
const DOCUMENTATION = new Set(["tag", "routeFile", "summary", "description", "queryParams", "requestSchemaRef", "responseSchemaRef"])
const entries = allowlist.PUBLIC_API_ALLOWLIST.map(entry =>
  Object.fromEntries(Object.entries(entry).filter(([key, value]) => !DOCUMENTATION.has(key) && value !== undefined)))

const paths = new Set([
  "/", "/api/v1", "/api/v1/VMS", "/api/v1/vms/", "/api/v1/vms/extra", "/api/v1/vms-list", "/api//v1/vms", "/api/v1/./vms", "/api/v1/../vms",
  "/api/v1/favorites", "/api/v1/pbs/a%2Fb/backups", "/api/v1/pbs/a%2fb/backups", "/api/v1/pbs/a%5Cb/backups", "/api/v1/pbs//backups",
  "/api/v1/admin/evpn-zones/discover", "/api/v1/admin/evpn-zones/collisions", "/api/v1/admin/evpn-zones/%64iscover",
])
for (const entry of allowlist.PUBLIC_API_ALLOWLIST) {
  const fill = (value: (name: string) => string) => entry.pattern.replace(/\{(\w+)\}/g, (_, name) => value(name))
  paths.add(fill(name => entry.segmentEnum?.[name]?.[0] ?? "x1"))
  paths.add(fill(() => "x1"))
  paths.add(fill(name => (name === entry.encodedSlashSegment ? "a%2Fb" : entry.segmentEnum?.[name]?.[0] ?? "x1")))
  paths.add(fill(() => "a%2Fb"))
  for (const bad of ["a%2F..", "a%2F%2Fb", "a%5Cb", "%E0%A4%A%2Fb"]) {
    if (entry.encodedSlashSegment) paths.add(fill(name => (name === entry.encodedSlashSegment ? bad : entry.segmentEnum?.[name]?.[0] ?? "x1")))
  }
  for (const [segment, values] of Object.entries({ ...entry.segmentEnum, ...entry.segmentExclude })) {
    for (const v of values) paths.add(fill(name => (name === segment ? v : entry.segmentEnum?.[name]?.[0] ?? "x1")))
  }
}
const matches = [...paths].map(path => ({
  path,
  allow: allowlist.allowHeaderForPath(path),
  entries: Object.fromEntries(METHODS.flatMap(method => {
    const match = allowlist.matchPublicApiPath(path, method)
    return match.ok ? [[method, match.entryId]] : []
  })),
}))

const secrets = ["pxc_", "pxc_1234567", "pxc_12345678", `pxc_${"a".repeat(43)}`, "pxc_AbCd-_90é", "Pxc_123456789"]

writeFileSync(new URL("node.json", import.meta.url), JSON.stringify({
  entries,
  scopes: Object.entries(scopes.SCOPE_DEFINITIONS).map(([id, permissions]) => ({
    id,
    permissions,
    parts: scopes.partsOfScope(id),
    write: scopes.isWriteScope(id),
    creatorChecked: scopes.isCreatorCheckedScope(id),
    readsAdminData: scopes.readsAdminData(id),
    fleet: scopes.FLEET_SCOPE_IDS.includes(id),
    providerOnly: scopes.PROVIDER_ONLY_SCOPE_IDS.includes(id),
  })),
  matches,
  hashes: secrets.map(secret => ({ secret, prefix: extractTokenPrefix(secret), hash: hashApiToken(secret) })),
}, null, 1).replace(/\[\n\s+("[^\]{]*?)\n\s*\]/g, (_, list) => `[${list.replace(/\n\s*/g, " ")}]`) + "\n")
