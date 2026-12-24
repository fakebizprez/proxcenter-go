// Prints what the DNS code of Node sends and answers.
const lib = `${process.cwd()}/src/lib/tls/dns`
const { buildSoaQuery, buildTxtUpdate, tsigSign, parseServer, createRfc2136Provider } = await import(`${lib}/providers/rfc2136.ts`)
const { createPowerDnsProvider } = await import(`${lib}/providers/powerdns.ts`)
const { createAcmeDnsProvider } = await import(`${lib}/providers/acmedns.ts`)
const { zoneCandidates, challengeRecordName } = await import(`${lib}/util.ts`)

const out: any = { messages: [], servers: [], names: [], calls: [], opens: [] }
const attempt = (f: () => any) => { try { return f() } catch (e: any) { return { error: e.message } } }

const long = 'x'.repeat(300)
for (const [zone, name, value] of [['Lab.Test.', '_acme-challenge.lab.test', 'value'], ['lab.test', '_acme-challenge.a.lab.test', long], ['lab.test', 'a..lab.test', 'v'], ['lab.test', `${'y'.repeat(64)}.lab.test`, 'v'], ['lab.test', `${'long.'.repeat(60)}lab.test`, 'v']])
  for (const action of ['add', 'delete']) out.messages.push({ zone, name, value, add: action === 'add', hex: attempt(() => buildTxtUpdate(0x1234, zone, name, value, action).toString('hex')) })
out.question = buildSoaQuery(0xfffe, 'lab.test').toString('hex')
out.signed = ['hmac-sha1', 'hmac-sha224', 'hmac-sha256', 'hmac-sha384', 'hmac-sha512'].map(algorithm => {
  const { message, mac } = tsigSign(buildSoaQuery(7, 'lab.test'), { name: 'Key.Lab.test', algorithm, secret: Buffer.from('c2VjcmV0', 'base64') }, 1790000000)
  return { algorithm, message: message.toString('hex'), mac: mac.toString('hex') }
})
for (const s of ['ns1.lab.test', 'ns1.lab.test:5353', ' 10.0.0.1 ', '10.0.0.1:53', '2001:db8::1', '[2001:db8::1]', '[2001:db8::1]:5353', 'a:b', 'a:0', 'a:65536', ':53', 'a:', 'a:b:53'])
  out.servers.push({ in: s, out: attempt(() => parseServer(s)) })
for (const n of ['lab.test', '*.Lab.test', 'a.b.lab.test.', 'test']) out.names.push({ in: n, record: challengeRecordName(n), zones: zoneCandidates(challengeRecordName(n)) })

const context = { fetch: undefined as any }
const key = { server: 'ns1', keyName: 'k', keyAlgorithm: 'hmac-sha256', keySecret: 'c2VjcmV0' }
for (const c of [key, { ...key, keyAlgorithm: 'HMAC-SHA512' }, { ...key, keyAlgorithm: 'hmac-md5' }, { ...key, keySecret: 'not base64!' }, { ...key, keySecret: 'c2Vj cmV0==' }, { ...key, server: 'x:y' }])
  out.opens.push({ id: 'rfc2136', credentials: c, error: attempt(() => { createRfc2136Provider(c as any, context); return null })?.error ?? null })
for (const apiUrl of ['http://pdns:8081', 'https://pdns/x/', 'pdns', 'ftp://pdns', 'http://'])
  for (const [id, make] of [['powerdns', createPowerDnsProvider], ['acmedns', createAcmeDnsProvider]] as const)
    out.opens.push({ id, credentials: { apiUrl, apiKey: 'k', username: 'u', password: 'p', subdomain: 's' }, error: attempt(() => { make({ apiUrl, apiKey: 'k', username: 'u', password: 'p', subdomain: 's' }, context); return null })?.error ?? null })

type Reply = [number, string]
const zone: Reply = [200, '{"id":"lab.test.","rrsets":[]}']
const set = (...contents: string[]): Reply => [200, JSON.stringify({ id: 'lab.test.', rrsets: [{ type: 'A', name: 'x.' }, { type: 'TXT', name: '_acme-challenge.LAB.test.', ttl: 300, records: contents.map((content, i) => ({ content, disabled: i === 1 })) }] })]
const none: Reply = [404, '{"error":"Not Found"}']
const cases: [string, Record<string, string>, string, Reply[]][] = [
  ['powerdns', { apiUrl: 'http://pdns:8081/api/v1/', apiKey: 'k' }, 'add', [none, zone, zone, [204, '']]],
  ['powerdns', { apiUrl: 'http://pdns:8081/', apiKey: 'k', serverId: 'a/b' }, 'add', [none, zone, set('"other"', '"off"'), [204, '']]],
  ['powerdns', { apiUrl: 'http://pdns/base/api', apiKey: 'k' }, 'add', [none, zone, set('"val" "ue"')]],
  ['powerdns', { apiUrl: 'http://pdns', apiKey: 'k' }, 'remove', [none, zone, set('"value"'), [204, '']]],
  ['powerdns', { apiUrl: 'http://pdns', apiKey: 'k' }, 'remove', [none, zone, set('"value"', '"other"'), [204, '']]],
  ['powerdns', { apiUrl: 'http://pdns', apiKey: 'k' }, 'remove', [none, zone, set('"other"')]],
  ['powerdns', { apiUrl: 'http://pdns', apiKey: 'k' }, 'remove', [none, zone, zone]],
  ['powerdns', { apiUrl: 'http://pdns', apiKey: 'k' }, 'check', [[422, ''], none]],
  ['powerdns', { apiUrl: 'http://pdns', apiKey: 'k' }, 'check', [[401, 'Unauthorized']]],
  ['powerdns', { apiUrl: 'http://pdns', apiKey: 'k' }, 'add', [none, zone, zone, [422, '{"error": "RRset  x\\n"}' + 'e'.repeat(400)]]],
  ['powerdns', { apiUrl: 'http://pdns', apiKey: 'k' }, 'check', [none, [200, '{}'], [200, '{}']]],
  ['acmedns', { apiUrl: 'https://auth/x/', username: 'u', password: 'p', subdomain: 's' }, 'add', [[200, '{"txt":"value"}']]],
  ['acmedns', { apiUrl: 'https://auth', username: 'u', password: 'p', subdomain: 's' }, 'add', [[401, '{"error":"forbidden"}']]],
  ['acmedns', { apiUrl: 'https://auth', username: 'u', password: 'p', subdomain: 's' }, 'remove', []],
  ['acmedns', { apiUrl: 'https://auth', username: 'u', password: 'p', subdomain: 's' }, 'check', [none]],
  ['acmedns', { apiUrl: 'https://auth', username: 'u', password: 'p', subdomain: 's' }, 'check', [[500, '']]],
]
for (const [id, credentials, what, replies] of cases) {
  const seen: any[] = []
  const left = [...replies]
  const fetch = async (url: string, init: any) => {
    seen.push({ method: init.method ?? 'GET', url: new URL(url).href, body: init.body ? JSON.parse(init.body) : null, headers: Object.fromEntries(new Headers(init.headers)) })
    const [status, body] = left.shift()!
    return new Response(status === 204 ? null : body, { status })
  }
  const p = (id === 'powerdns' ? createPowerDnsProvider : createAcmeDnsProvider)(credentials, { fetch: fetch as any })
  const name = '_acme-challenge.lab.test'
  let error = null
  try { await (what === 'add' ? p.addTxtRecord(name, 'value') : what === 'remove' ? p.removeTxtRecord(name, 'value') : p.checkAccess(name)) } catch (e: any) { error = e.message }
  out.calls.push({ id, credentials, what, replies, seen, error })
}
console.log(JSON.stringify(out, null, 1))
