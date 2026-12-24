// Prints how Node redirects, and what its listener for the load balancer does.
import http from 'node:http'
import net from 'node:net'
import { createRequire } from 'node:module'

const root = process.cwd()
const { redirectHost, forwardedFromHttps, buildHttpPolicy } = await import(`${root}/src/lib/tls/policy.ts`)
const { openRelay, stampForwardedFor } = createRequire(`${root}/`)('./proxy-relay.js')

const out: any = {}
out.hosts = ['pc.lab.test', 'pc.lab.test:3000', '10.0.0.1:80', '[2001:db8::1]:3000', '[2001:db8::1]', '[::1', '', ' a ', ':80'].map(h => ({ in: h, out: redirectHost(h) }))
out.behind = [['https', ''], ['HTTPS , http', ''], ['http', 'on'], ['', 'on'], ['', ' ON '], ['', 'off'], ['', ''], ['wss', ''], ['wss', 'on'], [',https', 'on']]
  .map(([proto, ssl]) => ({ proto, ssl, out: forwardedFromHttps(proto || undefined, ssl || undefined) }))
out.ports = ['https://pc', 'https://pc:8443/x', 'http://pc:3000', 'http://pc:80', 'pc', ''].map(u => ({ in: u, out: buildHttpPolicy({ enabled: false } as any, u).httpsPublicPort }))

out.shared = []
let n = 0
for (const env of [
  {}, { HA_ENABLED: 'true' }, { VIP: '10.0.0.100' }, { HA_ENABLED: 'true', VIP: '10.0.0.100' }, { HA_ENABLED: 'true', VIP: '10.0.0.100', HA_REDIRECT_DISABLED: 'true' },
  { HA_ENABLED: 'true', VIP: '10.0.0.100', APP_URL: 'https://pc.lab.test', NEXTAUTH_URL: 'https://PC.lab.test', HA_REDIRECT_EXEMPT_HOSTS: ' Node-A, ,10.0.0.7' },
  { HA_ENABLED: 'true', VIP: '10.0.0.100', APP_URL: 'https://10.0.0.100:8443', NEXTAUTH_URL: 'nonsense' }, { HA_ENABLED: 'true', VIP: '10.0.0.100', APP_URL: 'http://10.0.0.100:81' },
  { HA_ENABLED: 'true', VIP: '10.0.0.100', APP_URL: 'https://10.0.0.100:443' },
]) {
  for (const key of ['HA_ENABLED', 'VIP', 'HA_REDIRECT_DISABLED', 'APP_URL', 'NEXTAUTH_URL', 'HA_REDIRECT_EXEMPT_HOSTS']) delete process.env[key]
  Object.assign(process.env, env)
  const m = await import(`${root}/src/lib/ha/vipRedirect.ts?${n++}`)
  for (const host of ['10.0.0.41', '10.0.0.41:443', '10.0.0.100', '10.0.0.100:3000', 'localhost:3000', '127.0.0.1', 'pc.lab.test', 'PC.LAB.TEST:80', 'node-a', '10.0.0.7:1'])
    out.shared.push({ env, host, applies: m.vipRedirectApplies(host), origin: m.vipRedirectOrigin(), target: m.vipTarget() })
}

const server = http.createServer((req, res) => { stampForwardedFor(req); res.end(String(req.headers['x-forwarded-for'] ?? 'nobody')) })
await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
const relay = await openRelay(0, () => server)
const sig = '0d0a0d0a000d0a515549540a'
const v4 = (ip: string) => sig + '2111000c' + ip.split('.').map(x => Number(x).toString(16).padStart(2, '0')).join('') + '0a00000101bb01bb'
const v6 = (hex: string) => sig + '21210024' + hex + '00'.repeat(16) + '01bb01bb'
const request = (extra = '') => Buffer.from(`GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n${extra}\r\n`).toString('hex')
const cases: [string, string][] = [
  ['a check', sig + '20000000'], ['a check with more', sig + '20110004' + '01020304'], ['a client', v4('192.0.2.9') + request()],
  ['a client that lies', v4('192.0.2.9') + request('X-Forwarded-For: 1.1.1.1\r\n')], ['a proxy on this host', v4('127.0.0.1') + request('X-Forwarded-For: 192.0.2.3\r\n')],
  ['an IPv6 client', v6('20010db8000000000000000000000001') + request()], ['an IPv4 client on IPv6', v6('00000000000000000000ffffc0000209') + request()],
  ['a client and more', sig + '21110010' + 'c00002090a00000101bb01bb' + '04000100' + request()],
  ['no header', request()], ['version 1', Buffer.from('PROXY TCP4 192.0.2.9 10.0.0.1 1 2\r\n').toString('hex') + request()], ['UDP', sig + '2112000c' + 'c00002090a00000101bb01bb' + request()],
  ['another command', sig + '2211000c' + 'c00002090a00000101bb01bb' + request()], ['too short', sig + '21110004' + 'c0000209' + request()], ['too long', sig + '21110801' + '00'.repeat(2049)],
]
out.relay = []
for (const [name, hex] of cases) {
  const answer = await new Promise<string>(done => {
    const sock = net.connect(relay.port, '127.0.0.1', () => sock.write(Buffer.from(hex, 'hex')))
    let all = ''
    sock.on('data', d => { all += d }); sock.on('error', () => {}); sock.on('close', () => done(all))
  })
  out.relay.push({ name, hex, answer: answer.includes('\r\n\r\n') ? answer.split('\r\n\r\n')[1].replace(/^[0-9a-f]+\r\n|\r\n0$/g, '') : answer })
}
process.stdout.write(JSON.stringify(out, null, 1) + '\n', () => process.exit(0))
