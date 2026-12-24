// Records what the Node clients do, for vectors_test.go. Run in legacy/frontend:
//   node --import tsx ../../backend/proxmox/testdata/vectors.mts > ../../backend/proxmox/testdata/vectors.json
import net from 'node:net'
import http from 'node:http'
import { pathToFileURL } from 'node:url'

const load = async (p: string) => {
  const m = await import(pathToFileURL(`${process.cwd()}/src/lib/${p}.ts`).href)
  return m.default && Object.keys(m).length <= 2 ? m.default : m
}
console.log = console.warn = () => {}
const { pveFetch, classifyPveError } = await load('proxmox/client')
const { pbsFetch } = await load('proxmox/pbs-client')
const urls = await load('proxmox/urlUtils')
const capture = await load('proxmox/tlsCapture')
const kit = await load('proxmox/tlsTestKit')
const trust = await load('proxmox/tlsTrust')
const { x509, generateRsaKeys, privateKeyPem, randomSerial, RSA_SIGNING, subjectAltNames } = await load('tls/x509')

// ---- requests, as the bytes on the wire
let raw = ''
let answer = '{"data":1}'
let status = '200 OK'
const tcp = net.createServer(s => {
  let got = Buffer.alloc(0)
  s.on('error', () => {})
  s.on('data', d => {
    got = Buffer.concat([got, d])
    const text = got.toString('latin1')
    const end = text.indexOf('\r\n\r\n')
    if (end < 0) return
    const length = Number(/content-length: (\d+)/i.exec(text)?.[1] ?? 0)
    if (got.length < end + 4 + length) return
    raw = got.toString('utf8')
    const body = Buffer.from(answer, 'latin1')
    s.write(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: ${body.length}\r\n\r\n`)
    s.end(body)
  })
})
await new Promise<void>(r => tcp.listen(0, '127.0.0.1', r))
const base = `http://127.0.0.1:${(tcp.address() as any).port}`
const token = 'root@pam!t=s'

const form: [string, string][] = [
  ['name', "a b&c=d+e%f*g-h.i_j~k!l'(m)"], ['net0', 'virtio=BC:24,bridge=vmbr0'], ['ssh', 'ssh-rsa AA+/= é\u{1F600}\n'], ['z', ''], ['a', '1'], ['a', '2'],
]
const requests: any[] = []
const paths = [
  '/version', '/nodes/pve1/qemu/100/config?current=1&x=a b', "/x/'q'?a='b'", '/a/../b/./c', '/a/%2e%2E/b/%2e', '/a/..', '/a/.', '/a//b/', '/a\\b?c\\d',
  '/a"b<c>`{d}|^[e]?a"b<c>`{d}|^[e]', '/é/ü?é=ü', '/a#frag', '/a?b#frag', '/a?b?c', '/a%zz%', '/a\tb\nc', '/a ', '?type=vm', '', '/..', '/../../../x', '/a;b=c,d:@&=+$!*()~',
  `/nodes/pve1/storage/${encodeURIComponent("lo cal:iso/a'b(1)!*~é.iso")}?x=${encodeURIComponent("a'b c")}`, '/a\u007fb\u0001?\u007f\u0001',
]
const cases: any[] = [
  ...paths.map(path => ({ client: 'pve', method: 'GET', path })),
  ...['POST', 'PUT', 'DELETE'].flatMap(method => [
    { client: 'pve', method, path: '/x' },
    { client: 'pve', method, path: '/x', form },
    { client: 'pve', method, path: '/x', text: 'a=1&b=2', type: 'application/x-www-form-urlencoded' },
    { client: 'pve', method, path: '/x', text: 'memory=4096' },
    { client: 'pve', method, path: '/x', text: '' },
    { client: 'pbs', method, path: '/x' },
    { client: 'pbs', method, path: '/x', form },
    { client: 'pbs', method, path: '/x', json: { b: '<é&>', a: [1, true, null] } },
  ]),
  { client: 'pve', method: 'POST', path: '/x', json: { b: '<é&>', a: [1, true, null] } },
  { client: 'pbs', method: 'GET', path: '/admin/datastore' },
  { client: 'pbs', method: 'GET', path: '/a?b=c d' },
]
for (const c of cases) {
  const body = c.form ? new URLSearchParams(c.form) : c.text ?? c.json
  const headers = c.type ? { 'Content-Type': c.type } : undefined
  raw = ''
  let error
  await (c.client === 'pve' ? pveFetch : pbsFetch)({ baseUrl: base, apiToken: token }, c.path, { method: c.method, body, headers }).catch((e: any) => { error = e.message })
  requests.push({ ...c, raw: raw.replaceAll(base.slice(7), 'HOST'), error })
}

// ---- answers. The body is written byte by byte (latin1).
const answers: any[] = []
for (const [st, body] of [
  ['200 OK', '{"data":{"a":NaN,"b":Infinity,"name":"NaN x"}}'], ['200 OK', '{"data":-Infinity}'], ['200 OK', '{}'], ['200 OK', 'null'], ['200 OK', '[1]'], ['200 OK', '"x"'], ['200 OK', ''],
  ['200 OK', '<html>' + 'é'.repeat(300)], ['200 OK', '<\xf0\x9f\x98\x80>'.repeat(100)], ['200 OK', '\xef\xbb\xbf{"data":1}'], ['200 OK', '{"data":"\xff\xe9"}'], ['200 OK', '{"DATA":1,"data":2,"data":3}'],
  ['201 Created', '{"data":"ok"}'], ['302 Found', 'x'], ['401 No ticket', 'authentication failure'], ['500 Oops', '{"data":null,"message":"boom\\n"}'], ['500 Oops', ''], ['596 Broken pipe', ''],
] as const) for (const client of ['pve', 'pbs']) {
  status = st; answer = body
  const out: any = { client, status: st, body: Buffer.from(body, 'latin1').toString('base64') }
  try {
    out.data = await (client === 'pve' ? pveFetch : pbsFetch)({ baseUrl: base, apiToken: token }, '/x')
    if (out.data === undefined) out.undefined = true
  } catch (e: any) { out.error = e.message; out.code = e.statusCode }
  answers.push(out)
}

// ---- failures of the connection
const failures: Record<string, any> = {}
const fail = async (name: string, conn: any, init: any = {}, opts: any = {}) => {
  const e: any = await pveFetch({ apiToken: token, ...conn }, '/x', init, opts).then(() => ({ message: 'no error' }), (x: any) => x)
  failures[name] = { message: e.message.replaceAll(/127\.0\.0\.1:\d+/g, 'HOST'), class: classifyPveError(e) }
  const p: any = await pbsFetch({ apiToken: token, ...conn }, '/x', init, opts).then(() => ({ message: 'no error' }), (x: any) => x)
  failures[name].pbs = p.message.replaceAll(/127\.0\.0\.1:\d+/g, 'HOST')
}
const listen = async (s: any) => { await new Promise<void>(r => s.listen(0, '127.0.0.1', r)); return `127.0.0.1:${s.address().port}` }
const silent = net.createServer(s => { s.on('error', () => {}) })
const silentAt = await listen(silent)
const closing = net.createServer(s => { s.on('error', () => {}); s.once('data', () => s.end()) })
const closingAt = await listen(closing)
const reset = net.createServer(s => { s.on('error', () => {}); s.once('data', () => s.resetAndDestroy()) })
const resetAt = await listen(reset)
const half = net.createServer(s => { s.on('error', () => {}); s.once('data', () => { s.end('HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{') }) })
const halfAt = await listen(half)
await fail('refused', { baseUrl: 'http://127.0.0.1:1' })
await fail('unknown host', { baseUrl: 'http://nowhere.invalid:1' })
await fail('no answer', { baseUrl: `http://${silentAt}` }, {}, { timeoutMs: 50 })
await fail('caller left', { baseUrl: `http://${silentAt}` }, { signal: AbortSignal.abort() })
await fail('closed', { baseUrl: `http://${closingAt}` })
await fail('closed tls', { baseUrl: `https://${closingAt}` })
await fail('reset', { baseUrl: `http://${resetAt}` })
await fail('reset tls', { baseUrl: `https://${resetAt}` })
await fail('cut short', { baseUrl: `http://${halfAt}` })
await fail('no tls handshake', { baseUrl: `https://${silentAt}` }, {}, { timeoutMs: 50 })
await fail('not tls', { baseUrl: `https://${base.slice(7)}` })
await fail('bad url', { baseUrl: 'not a url' })
await fail('bad scheme', { baseUrl: 'ftp://127.0.0.1' })
await fail('bad header', { baseUrl: base, apiToken: 'a\nb' })

// ---- certificates
const DAY = 86_400_000
const cert = async (o: any) => {
  const keys = await generateRsaKeys()
  const extensions = [new x509.BasicConstraintsExtension(!!o.ca, undefined, true)]
  if (o.names) extensions.push(subjectAltNames(o.names))
  if (o.client) extensions.push(new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.clientAuth]))
  const common = { serialNumber: randomSerial(), notBefore: new Date(Date.now() - 9 * DAY), notAfter: new Date(Date.now() + (o.expired ? -DAY : 9 * DAY)), signingAlgorithm: RSA_SIGNING, extensions }
  const c = o.by
    ? await x509.X509CertificateGenerator.create({ ...common, subject: `CN=${o.cn}`, issuer: o.by.cert.subject, signingKey: o.by.keys.privateKey, publicKey: keys.publicKey })
    : await x509.X509CertificateGenerator.createSelfSigned({ ...common, name: `CN=${o.cn}`, keys })
  return { cert: c, keys, certPem: c.toString('pem'), pem: c.toString('pem'), keyPem: await privateKeyPem(keys.privateKey) }
}
const ca = await cert({ cn: 'ca', ca: true })
const other = await cert({ cn: 'ca', ca: true })
const oldCA = await cert({ cn: 'old', ca: true, expired: true })
const sub = await cert({ cn: 'sub', ca: true, by: ca })
const leaves: Record<string, any> = {
  node: await cert({ cn: 'pve1', by: ca, names: ['127.0.0.1', 'localhost'] }),
  'other name': await cert({ cn: 'localhost', by: ca, names: ['10.9.9.9', 'pve9'] }),
  'name only in CN': await cert({ cn: 'localhost', by: ca }),
  'only an address': await cert({ cn: 'localhost', by: ca, names: ['10.9.9.9'] }),
  expired: await cert({ cn: 'pve1', by: ca, names: ['127.0.0.1', 'localhost'], expired: true }),
  'client only': await cert({ cn: 'pve1', by: ca, names: ['127.0.0.1', 'localhost'], client: true }),
  'by the old authority': await cert({ cn: 'pve1', by: oldCA, names: ['127.0.0.1', 'localhost'] }),
  'by a lower authority': await cert({ cn: 'pve1', by: sub, names: ['127.0.0.1', 'localhost'] }),
  'self-signed': await cert({ cn: 'pbs', names: ['pbs'] }),
  'self-signed expired': await cert({ cn: 'pbs', names: ['pbs'], expired: true }),
}
const anchor = (kind: string, c: any, checkName = true) => ({ kind, pem: c.pem, fingerprint: trust.pemFingerprint(c.pem), checkName })
const tls: any[] = []
let n = 10 // Node shares a pool by fingerprint, so each made-up one is new
for (const [name, leaf] of Object.entries(leaves)) {
  const s = await kit.serveTls(leaf)
  const modes: Record<string, any> = {
    system: {},
    insecure: { insecureDev: true, tls: anchor('cluster_ca', other) },
    authority: { tls: anchor('cluster_ca', ca) },
    'authority without name': { tls: anchor('cluster_ca', ca, false) },
    'other authority': { tls: anchor('cluster_ca', other, false) },
    'old authority': { tls: anchor('cluster_ca', oldCA, false) },
    'lower authority': { tls: anchor('cluster_ca', sub, false) },
    'leaf as authority': { tls: anchor('cluster_ca', leaf, false) },
    pinned: { tls: anchor('certificate', leaf) },
    'pinned, other fingerprint': { tls: { ...anchor('certificate', leaf), fingerprint: `AA:${n++}` } },
    'pinned to the node': { tls: anchor('certificate', leaves.node) },
    'pinned to the authority': { tls: anchor('certificate', ca) },
    'unreadable anchor': { tls: { kind: 'cluster_ca', pem: 'garbage', fingerprint: 'AA', checkName: true } },
  }
  for (const [mode, m] of Object.entries(modes)) for (const host of ['127.0.0.1', 'localhost']) {
    const e: any = await pveFetch({ baseUrl: `https://${host}:${s.port}`, apiToken: token, ...m }, '/x').then(() => null, (x: any) => x)
    tls.push({ leaf: name, mode, host, error: e ? e.message.replaceAll(/([0-9A-F]{2}:){31}[0-9A-F]{2}/g, 'FP').replace(/AA:\d+/, 'AA:BB') : '', class: e ? classifyPveError(e) : '' })
  }
  await s.close()
}

// ---- addresses
const origins = [
  'https://PVE.lan:8006/', 'https://pve.lan', 'http://pve.lan', 'https://pve.lan:443/x/', 'https://10.0.0.1:8006', 'https://[FD00::1]:8006', 'https://[::ffff:10.0.0.1]', 'https://u:p@h:1/a', 'https://127.1:8006',
  'https://2130706433', 'https://0x7f.0.0.1', 'https://0177.0.0.1', 'https://1.2.3.4.', 'https://1.2.3.256', 'https://256', 'https://a.1', 'https://h:99999', 'https://h:', 'https://', 'garbage ', 'not a url', '10.0.0.1:8006', 'https:/h', 'https:h', 'https:\\\\h\\x',
  ' https://h:8006 ', 'https://a%62c', 'https://a b', 'https://h?x#y', 'https://h/a/../b/', 'https://exa_mple:1', 'https://h:080', 'https://a..b', 'https://a%00', 'https://[::1%25eth0]', 'https://%31%32%37.1', 'https://h/a b/',
]
const attempt = (f: () => any) => { try { return f() } catch { return null } }
const addresses = origins.map(url => ({
  url, host: urls.extractHostFromUrl(url), port: urls.extractPortFromUrl(url), origin: capture.connectionOrigin(url),
  replaced: Object.fromEntries(['10.0.0.9', 'pve9.lan', 'fd00::9', '[fd00::9]', '', '10.0.0.9/24', 'h:1', 'a b'].map(h => [h, attempt(() => urls.replaceHostInUrl(url, h))])),
  endpoint: attempt(() => capture.parseEndpoint(url)),
}))

const ascii = Array.from({ length: 128 }, (_, i) => String.fromCharCode(i)).join('') + 'é€😀'
process.stdout.write(JSON.stringify({ requests, answers, failures, tls, addresses, encoding: { text: ascii, form: new URLSearchParams([['k', ascii]]).toString(), component: encodeURIComponent(ascii) } }, null, 1) + '\n')
process.exit(0)
