// Prints certificates that Node made, and what its HTTPS code says about them
// and about settings. The keys are made for this file only.
import { generateKeyPairSync } from 'node:crypto'

const lib = `${process.cwd()}/src/lib/tls`
const { x509, generateRsaKeys, privateKeyPem, RSA_SIGNING } = await import(`${lib}/x509.ts`)
const { generateSelfSigned } = await import(`${lib}/selfSigned.ts`)
const pem = await import(`${lib}/pem.ts`)
const { tlsSettingsSchema, DEFAULT_TLS_SETTINGS } = await import(`${lib}/schema.ts`)
const { hstsHeaderValue } = await import(`${lib}/policy.ts`)
const { nextBackoff, shouldRenew, isOrderRunning } = await import(`${lib}/renew.ts`)
const { checkPublicUrlCoherence } = await import(`${lib}/urlCoherence.ts`)

const out: any = {}
const from = new Date('2026-01-01T00:00:00Z'), until = new Date('2125-01-01T00:00:00Z')
const describe = (text: string) => { const p = pem.parseCertificate(text); return { ...p, cert: text } }

const own = await generateSelfSigned({ commonName: 'pc.lab.test', sanNames: ['pc.lab.test', '10.0.0.5', '2001:db8::5'], days: 36000 })
out.own = { ...describe(own.certPem), key: own.keyPem }

const root = await generateRsaKeys(), middle = await generateRsaKeys(), leaf = await generateRsaKeys()
const make = (subject: string, issuer: string, keys: any, signer: any, extensions: any[] = [], serialNumber = '0a01') =>
  x509.X509CertificateGenerator.create({ serialNumber, subject, issuer, notBefore: from, notAfter: until, publicKey: keys.publicKey, signingKey: signer.privateKey, signingAlgorithm: RSA_SIGNING, extensions })
const rootName = 'C=DE, ST=Berlin, L=Berlin, O=Lab \\, Inc, OU=IT, CN=Lab Root, E=ca@lab.test', middleName = 'DC=test, DC=lab, CN=Middle'
const rootPem = (await make(rootName, rootName, root, root)).toString('pem')
const middlePem = (await make(middleName, rootName, middle, root)).toString('pem')
const alt = new x509.SubjectAlternativeNameExtension([{ type: 'dns', value: 'only.lab.test' }, { type: 'email', value: 'a@lab.test' }, { type: 'url', value: 'https://lab.test/x' }, { type: 'ip', value: '::1' }])
const leafPem = (await make('O=Lab', middleName, leaf, middle, [alt], '00ff01')).toString('pem')
const bare = (await make('O=\\#a\\+b\\<c\\>\\;\\"d\\\\e é, CN=two, CN=names', rootName, leaf, root)).toString('pem')
out.certificates = [rootPem, middlePem, leafPem, bare].map(describe)

const key = await privateKeyPem(leaf.privateKey), other = await privateKeyPem(root.privateKey)
const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey
const form = (o: any) => ec.export(o).toString()
const verdict = (cert: string, chain: string, key: string) => {
  try {
    const c = pem.normalizeCertificatePem(cert, 'certificate'), n = chain.trim() ? pem.normalizeCertificatePem(chain, 'chain') : null
    pem.assertKeyMatchesCertificate(c, key)
    pem.assertChainOrder(c, n)
    pem.assertNotExpired(c)
    return { code: 'ok', message: '' }
  } catch (e: any) { return { code: e.code, message: e.message } }
}
const crlf = (s: string) => s.replace(/\n/g, '\r\n')
const bundles: [string, string, string, string][] = [
  ['a certificate', leafPem, '', key],
  ['its chain', leafPem, `${middlePem}\n${rootPem}`, key],
  ['a chain without its middle', leafPem, rootPem, key],
  ['a chain the wrong way round', leafPem, `${rootPem}\n${middlePem}`, key],
  ['lines of Windows', crlf(leafPem), crlf(middlePem), crlf(key)],
  ['text around', `subject=x\n${leafPem}\nend`, '  \n', `Bag\n${key}`],
  ['another key', leafPem, '', other],
  ['a key of another kind', leafPem, '', form({ type: 'pkcs8', format: 'pem' })],
  ['a locked key', leafPem, '', form({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'x' })],
  ['a locked old key', leafPem, '', form({ type: 'sec1', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'x' })],
  ['a key in the certificate', key + leafPem, '', key],
  ['a key of OpenSSH', `-----BEGIN OPENSSH PRIVATE KEY-----\n`, '', key],
  ['a key of PGP', leafPem, `-----BEGIN PGP PRIVATE KEY BLOCK-----`, key],
  ['a hidden key', `${leafPem}\n-----BEGIN CERTIFICATE-----\n${key.split('\n').slice(1, -2).join('\n')}\n-----END CERTIFICATE-----`, '', key],
  ['a key before a certificate', `-----BEGIN CERTIFICATE-----\n${key.split('\n').slice(1, -2).join('\n')}\n${leafPem}`, '', key],
  ['nothing', '', '', key],
]
out.bundles = bundles.map(([name, cert, chain, key]) => ({ name, cert, chain, key, ...verdict(cert, chain, key) }))

const change = (path: string, value: any) => {
  const s = structuredClone(DEFAULT_TLS_SETTINGS) as any
  const parts = path.split('.'), last = parts.pop()!
  let at = s
  for (const p of parts) at = at[p]
  if (value === undefined) delete at[last]; else at[last] = value
  return s
}
const forms: any[] = [DEFAULT_TLS_SETTINGS, null, 'x', [], {}]
for (const [path, values] of Object.entries({
  enabled: [1, null, undefined], minVersion: ['TLSv1.1', null, 3], source: ['x'], hsts: [null, [], {}],
  'hsts.maxAge': [3599, 3600, 63072000, 63072001, 3600.5, '3600', null],
  'acme.directoryUrl': [' https://ca/x ', 'http://ca', 'ca', '', 'https://', 'https:/ca', 'https://a b', 'HTTPS://CA', 'https://ca:99999', null],
  'acme.email': ['', 'a@b.co', 'a@b', 'A.b+c@x-y.example', '.a@b.co', 'a..b@c.co', "o'n@b.co", 'a@b.co ', 'a@-b.co', 5],
  'acme.domains': [[], ['a'], [' A.b '], ['*.a.b'], ['*'], ['a.*.b'], ['a_b'], ['-a'], ['a-'], ['10.0.0.1'], ['::1'], [''], ['x'.repeat(64)], [`${'x'.repeat(60)}.`.repeat(5)], ['a.'], Array(21).fill('a'), 'a', [1, ' ']],
  'acme.renewBeforeDays': [0, 1, 85, 86], 'acme.eab': [null, {}, { kid: ' a ', hmacKey: ' b ' }, { kid: '', hmacKey: ' ' }, undefined],
  'acme.challenge': [undefined, 'tls-alpn-01', null],
  'acme.dns': [undefined, null, {}, { provider: 'bind', credentials: { a: 1 }, validationDelaySeconds: 601 }, { provider: 'powerdns', credentials: { [('k').repeat(65)]: 'v' }, validationDelaySeconds: 0 }, { provider: 'powerdns', credentials: { b: 'v'.repeat(8193) }, validationDelaySeconds: 0 }],
  order: [{ status: 'x', step: 'y'.repeat(201), startedAt: 1, finishedAt: null, message: 'z'.repeat(2001) }], lastError: [{}, { at: 'a', message: 'b' }], failureCount: [-1, 1.5], nextAttemptAt: [undefined, 1],
})) for (const value of values as any[]) forms.push(change(path, value))
out.forms = forms.map(form => { const r = tlsSettingsSchema.safeParse(form); return { form, ok: r.success, value: r.success ? r.data : null, problems: r.success ? null : r.error.flatten() } })

out.hsts = [[false, 1, true, true], [true, 3600, false, false], [true, 5, true, false], [true, 5, true, true]].map(([enabled, maxAge, includeSubDomains, preload]) => ({ enabled, maxAge, includeSubDomains, preload, header: hstsHeaderValue({ enabled, maxAge, includeSubDomains, preload } as any) }))
const now = new Date('2026-06-01T00:00:00Z')
out.backoff = [0, 1, 2, 3, 4, 5, 9, 60].map(n => ({ n, minutes: (nextBackoff(n, now).getTime() - now.getTime()) / 60000 }))
const days = (n: number) => new Date(now.getTime() + n * 86400000)
out.due = []
for (const enabled of [true, false]) for (const source of ['acme', 'uploaded']) for (const domains of [['a'], []]) for (const next of [null, days(1).toISOString(), days(-1).toISOString(), 'x'])
  for (const active of [null, { source: 'acme', notAfter: days(30) }, { source: 'acme', notAfter: days(31) }, { source: 'self_signed', notAfter: days(-1) }]) {
    const settings: any = { ...DEFAULT_TLS_SETTINGS, enabled, source, nextAttemptAt: next, acme: { ...DEFAULT_TLS_SETTINGS.acme, domains } }
    out.due.push({ enabled, source, domains, next, active, due: shouldRenew(settings, active, now) })
  }
out.running = [['pending', null], ['pending', now.toISOString()], ['pending', new Date(now.getTime() - 29 * 60000).toISOString()], ['pending', new Date(now.getTime() - 30 * 60000).toISOString()], ['pending', 'x'], ['ok', now.toISOString()]]
  .map(([status, startedAt]) => ({ status, startedAt, running: isOrderRunning({ status, startedAt } as any, now) }))
out.urls = [[null, null], ['https://a', 'https://b'], ['http://a', 'a'], ['https://a', 'HTTPS://b/'], ['x:y', '://']].map(([APP_URL, NEXTAUTH_URL]) => ({ APP_URL, NEXTAUTH_URL, ...checkPublicUrlCoherence({ APP_URL: APP_URL ?? undefined, NEXTAUTH_URL: NEXTAUTH_URL ?? undefined } as any) }))
process.stdout.write(JSON.stringify(out) + '\n', () => process.exit(0))
