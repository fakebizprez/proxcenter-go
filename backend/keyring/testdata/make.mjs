// Makes node.json with the frozen Node code: run "node make.mjs" in this
// folder. With "open <private hex> <sealed>" it opens an escrow made by Go.
import { registerHooks } from 'node:module'
import { writeFileSync } from 'node:fs'

const keyring = new URL('../../../legacy/frontend/src/lib/crypto/keyring/', import.meta.url)
registerHooks({
  resolve(name, context, next) {
    // The database and the audit log are not needed here.
    if (name.startsWith('@/')) return { url: 'data:text/javascript,export const prisma = {}, audit = () => {}, hasServerFeature = () => {}, Features = {}', shortCircuit: true }
    if (name.startsWith('.') && context.parentURL?.startsWith(keyring.href) && !name.endsWith('.ts')) return next(`${name}.ts`, context)
    return next(name, context)
  },
  load(url, context, next) {
    const out = next(url, context)
    if (url.endsWith('/recovery.ts')) out.source = `${out.source}\nexport { newRecoveryPair, unescrow }\n`
    return out
  },
})
const { newRecoveryPair, escrow, unescrow } = await import(new URL('recovery.ts', keyring))
const { sealKekSettings } = await import(new URL('kekSettings.ts', keyring))

if (process.argv[2] === 'open') {
  console.log(unescrow(Buffer.from(process.argv[3], 'hex'), process.argv[4]).toString())
} else {
  const { publicKey, privateRaw } = newRecoveryPair()
  const secret = 'proxcenter-test-app-secret'
  const ovh = { PROXCENTER_KEK_PROVIDER: 'ovh', PROXCENTER_KEK_OVH_ENDPOINT: 'http://kms.test', PROXCENTER_KEK_OVH_OKMS_ID: 'okms-1', PROXCENTER_KEK_OVH_KEY_ID: 'key-1', PROXCENTER_KEK_OVH_TOKEN: 'pat-1' }
  writeFileSync(new URL('node.json', import.meta.url), `${JSON.stringify({
    recoveryPublic: publicKey,
    recoveryPrivateHex: privateRaw.toString('hex'),
    escrowed: escrow(publicKey, Buffer.from('escrowed by node')),
    kekToKMS: sealKekSettings(secret, { current: ovh, previous: 'base' }),
    kekFromKMS: sealKekSettings(secret, { current: null, previous: ovh }),
  }, null, 2)}\n`)
}
