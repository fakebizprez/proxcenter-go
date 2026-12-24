// Prints what the syslog code of Node makes of the cases below.
import { cases, parse, print, vary } from '../../../harness/vectors/cases.mts'

const lib = `${process.cwd()}/src/lib/syslog`
const { syslogConfigSchema, syslogDestinationSchema } = await import(`${lib}/types.ts`)
const { formatSyslogMessage } = await import(`${lib}/format.ts`)
const { defaultSyslogHostname } = await import(`${lib}/forwarder.ts`)

const dest = { id: ' d1 ', name: 'SIEM', enabled: false, host: 'h.example', port: 514, transport: 'udp', format: 'cef', framing: 'octet-counting', facility: 4, hostname: 'node-1', categories: ['auth', 'alerts'],
  tls: { verify: false, ca: 'x', serverName: ' s ' } }
vary('destination', dest, { port: [1, 65535, 65536], facility: [23, 24], hostname: ['a b', 'é', 'x'.repeat(256)], categories: [['auth', 'k8s'], Array(22).fill('auth'), Array(23).fill('bad')],
  tls: [{ verify: 1 }, { ca: 5, serverName: 'x'.repeat(254) }], name: ['x'.repeat(65)] })
vary('syslog', { version: 1, destinations: [dest] }, { version: [2], destinations: [Array(20).fill(dest), Array(21).fill(1), [dest, { ...dest, port: 0 }, 5]] })

const event = { id: 'e1', timestamp: '2026-03-07T09:06:01.020Z', tenantId: 'default', userId: 'u1', userEmail: 'a@example.test', apiTokenId: null, action: 'update', category: 'settings', resourceType: 'syslog',
  resourceId: '100', resourceName: 'web "1" ]\\|=', details: { b: 1, a: 'x\ny', password: 'p', nested: { token: 't', tokenId: 'i' } }, ipAddress: '::ffff:10.0.0.1', userAgent: 'Mozilla/5.0 (X; y=z|w)', status: 'success', errorMessage: null }
const events = [event, { ...event, status: 'failure', errorMessage: 'No: a=b | c\r\n]' + 'é😀'.repeat(400) }, { ...event, status: 'warning', timestamp: '2026-12-24T23:59:59.999Z', userAgent: 'u'.repeat(257) },
  { ...event, userEmail: null }, { ...event, userEmail: null, userId: null, apiTokenId: 't1' }, { ...event, userEmail: null, userId: null, resourceType: null, resourceId: null, resourceName: null, ipAddress: 'unknown', userAgent: null, details: null },
  { ...event, details: {}, action: 'a b é ' + 'x'.repeat(40), ipAddress: '2001:db8::1' }, { ...event, details: { text: '😀'.repeat(2100) } }, { ...event, details: { list: [1, { secret: 's' }], html: '<&>\u2028\u007f' }, tenantId: 'acme' }]
for (const e of events) for (const format of ['rfc5424', 'rfc3164', 'cef']) for (const hostname of ['node-1', 'a b é' + 'x'.repeat(300)]) cases.push(['format', { event: e, format, hostname }])
for (const machine of ['node-1', '0123456789ab', '0123456789abc', '0123456789AB'])
  for (const urls of [{}, { APP_URL: 'https://PX.example.test:8443/x', NEXTAUTH_URL: 'https://b.example' }, { APP_URL: 'http://localhost:3000', NEXTAUTH_URL: 'https://b.example' }, { APP_URL: 'http://[::1]/', NEXTAUTH_URL: 'nonsense' }, { APP_URL: 'https://[2001:db8::1]:1' }])
    cases.push(['hostname', { machine, urls }])

print({
  destination: parse(syslogDestinationSchema), syslog: parse(syslogConfigSchema), hostname: v => defaultSyslogHostname(v.machine, v.urls),
  format: v => formatSyslogMessage({ ...v.event, timestamp: new Date(v.event.timestamp) }, { facility: 13, format: v.format }, { hostname: v.hostname, pid: 42, version: '1.6.0' }),
})
