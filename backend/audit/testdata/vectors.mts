// Runs the audit code of Node on the cases below and prints its rows. Go
// checks itself against them. See TestNodeVectors for how to run it.
const lib = `${process.cwd()}/src/lib`
const { withAudit } = await import(`${lib}/audit/withAudit.ts`)
const { getAuditLogs } = await import(`${lib}/audit/index.ts`)
const { prisma } = await import(`${lib}/db/prisma.ts`)

const guest = { category: 'vms', resourceType: 'guest', resourceParam: 'vmid', resourceTypeParam: 'type', resourceBodyField: 'vmid', resourceNameBodyField: 'name' }
type Case = { name: string; spec?: object; method?: string; url?: string; params?: object; body?: string; status?: number; answer?: string; type?: string; answerType?: string }
const ok = '{"ok":true}'
const cases: Case[] = [
  { name: 'plain', url: '/api/v1/g/100?dry=1&x=y&x=z', params: { type: 'qemu', vmid: '100' }, body: '{"name":"web-01","password":"hunter2","nested":{"token":"abc","keep":1}}' },
  { name: 'container', params: { type: 'lxc', vmid: '200' }, body: '{}', status: 409, answer: '{"error":"locked","message":"other"}' },
  { name: 'id from the body', body: '{"vmid":200,"name":42}' },
  { name: 'large id', body: '{"vmid":1e21,"name":"é"}' },
  { name: 'list id', body: '{"vmid":[1,"a",null,true,[2,null,3],{}],"name":""}' },
  { name: 'infinite id', body: '{"vmid":1e999,"n":-1e999,"z":-0,"small":1e-7,"big":12345678901234567890}' },
  { name: 'put', method: 'PUT', body: '[1,2.50,{"secret":"x"}]' },
  { name: 'patch', method: 'PATCH', body: 'null' },
  { name: 'delete', method: 'DELETE' },
  { name: 'text body', body: '"\\u2028 <b>"' },
  { name: 'bad body', body: '{bad}' },
  { name: 'BOM', body: '\ufeff{"a":1}' },
  { name: 'not JSON', body: '{"a":1}', type: 'text/plain' },
  { name: 'JSON with a charset', body: '{"a":1}', type: 'Application/JSON; charset=utf-8' },
  { name: 'body omitted', spec: { category: 'security', action: 'update', omitRequestBody: true }, body: '{"role":"r"}' },
  { name: 'longest request', body: JSON.stringify({ a: '\u2028"\n\b\u0001\u007f😀' + 'z'.repeat(8192 - 8 - 16) }) },
  { name: 'request too long', body: JSON.stringify({ a: '\u2028"\n\b\u0001\u007f😀' + 'z'.repeat(8192 - 8 - 15) }) },
  { name: 'long once, short redacted', body: JSON.stringify({ apiKey: 'z'.repeat(9000) }) },
  { name: 'keys', body: JSON.stringify(Object.fromEntries(('password passwd passphrase PassWord passwordId secret secretName secret_id clientSecretId token tokenId tokenPrefix token_count apiKey api_key api-key ' +
    'privateKey private_key_path keyPem hmac credentials credentialType authorization cookie otp totpEnabled openaiKey anthropicKey sshKeyEnc key_encrypted key keys settingKey cache_key ' +
    'licenseKey publicKey fingerprint keyFingerprint kubeconfig talosConfig kubeconfigPath keyring keyringPath yaml manifest values values_yaml valuesContent valuesFile user passExpiresAt tokenExpireAt monkey notes 0 __proto__x').split(' ').map(k => [k, 'v']))) },
  { name: 'masked values', body: '{"token":null,"secret":"","password":0,"otp":false,"credentials":{"a":1},"apiKey":[1]}' },
  { name: 'odd query', url: '/api/v1/a%20b/c?password=p&a+b=c+d&e=%zz&f=%C3%A9&g=%ff&&h&=i&token=&j=1;k=2&l=%', body: '{}' },
  { name: 'message', status: 502, answer: '{"message":"Upstream said no"}' },
  { name: 'error is an object', status: 500, answer: '{"error":{"code":1}}' },
  { name: 'error is empty', status: 500, answer: '{"error":"","message":"m"}' },
  { name: 'error is null', status: 500, answer: 'null' },
  { name: 'long error', status: 500, answer: JSON.stringify({ error: 'x'.repeat(498) + '😀' + 'y'.repeat(200) }) },
  { name: 'cut emoji', status: 500, answer: JSON.stringify({ error: 'x'.repeat(499) + '😀' }) },
  { name: 'text error', status: 500, answer: 'nope', answerType: 'text/plain' },
  { name: '401', status: 401, answer: '{"error":"Unauthorized"}' },
  { name: '304', status: 304 },
]

const written = []
for (const c of cases) {
  const method = c.method ?? 'POST'
  const headers: Record<string, string> = {}
  if (c.body !== undefined) {
    headers['content-type'] = c.type ?? 'application/json'
    headers['content-length'] = String(Buffer.byteLength(c.body))
  }
  const url = c.url ?? '/api/v1/x'
  const status = c.status ?? 200
  const answer = status === 304 ? null : c.answer ?? ok
  const res = await withAudit(c.spec ?? guest, async () => new Response(answer, { status, headers: { 'content-type': c.answerType ?? 'application/json' } }))(
    new Request(`http://t${url}`, { method, headers, body: c.body }), { params: Promise.resolve(c.params ?? {}) })
  await res.text()
  const rows = (await getAuditLogs({ tenantId: 'default' })).data.map(({ id, timestamp, ...row }: any) => row)
  written.push({ ...c, url, method, status, answer, spec: c.spec ?? guest, row: rows[0] ?? null })
  await prisma.auditLog.deleteMany()
}

// Rows to read back, written as SQL text so that both sides start from the
// same JSON.
const seed = [
  { id: 'a', action: 'start', email: 'Ann@example.test', name: '50% off', details: '{"b": 1.0, "10": 2, "9": 3, "a": 1e21, "c": [0.10, -0.0], "d": "\\u2028<é>"}' },
  { id: 'b', action: 'stop', email: 'bob@example.test', name: 'a_b', details: 'null' },
  { id: 'c', action: 'start', email: null, name: 'aXb\\', details: null },
  { id: 'd', action: 'delete', email: 'ann@example.test', name: null, details: '[]' },
]
for (const [i, s] of seed.entries()) {
  await prisma.$executeRaw`INSERT INTO audit_logs (id, tenant_id, timestamp, action, category, user_email, resource_name, details)
    VALUES (${s.id}, 'default', ${new Date(Date.UTC(2026, 0, 1 + i))}::timestamp, ${s.action}, 'vms', ${s.email}, ${s.name}, ${s.details}::text::jsonb)`
}
const filters: Record<string, unknown>[] = [
  {}, { action: 'start' }, { limit: 2, offset: 1 }, { search: 'ann' }, { search: 'Ann' }, { search: '%' }, { search: 'a_b' }, { search: '50%o' }, { search: '\\' }, { search: 'b\\' }, { search: 'sta' },
  { startDate: '2026-01-02' }, { endDate: '2026-01-02T00:00:00.000Z' }, { startDate: '2026-01-02T00:00:00.001Z', endDate: '2026-01-03T01:00+01:00' }, { startDate: 'x' }, { status: 'failure' }, { category: 'vms', action: 'stop' },
]
const read = []
for (const f of filters) {
  try {
    read.push({ filter: f, page: await getAuditLogs({ tenantId: 'default', ...f } as any) })
  } catch {
    read.push({ filter: f, page: null })
  }
}
process.stdout.write(JSON.stringify({ written, seed, read }, null, 1) + '\n', () => process.exit(0))
