// Makes web.json with the code of the web interface, or opens notes with it:
//
//	bun desktop/client/sealed/testdata/web.ts > desktop/client/sealed/testdata/web.json
//	bun desktop/client/sealed/testdata/web.ts <passphrase> <lock as JSON> <note>...
import { changePassphrase, deriveSecureKey, generateSalt, openSecureNote, sealSecureNote, unwrapPreviousKeys } from "../../../../.reference/legacy/frontend/src/lib/secureNotes/crypto"

const [passphrase, lock, ...notes] = process.argv.slice(2)
if (lock) {
  const l = JSON.parse(lock)
  const key = await deriveSecureKey(passphrase, l.salt, l.iterations)
  if (key.proofHash !== l.proofHash) throw new Error("wrong passphrase")
  const all = [key, ...(await unwrapPreviousKeys(key, l.previousKeys ?? []))]
  const out: string[] = []
  for (const note of notes) out.push(await openSecureNote(note, all.find(k => note.includes(":" + k.fingerprint + ":"))!))
  console.log(JSON.stringify(out))
} else {
  const first = "  Cafe\u0301 am Morgen \ufeff" // is cleaned: a combined letter, and space around it
  const second = "a second passphrase"
  const text = "root: s3cret\n\n**Ärger** with 日本語 and 🔑\n" + "the same line\n".repeat(20)
  const key = await deriveSecureKey(first, generateSalt(), 100_000)
  const change = await changePassphrase(key, [], first, second, 100_000)
  const third = await changePassphrase(change.key, change.previousKeys, second, "the third passphrase", 100_000)
  const lockOf = (k: any, previousKeys: any) => ({ salt: k.salt, iterations: k.iterations, proofHash: k.proofHash, previousKeys })
  console.log(JSON.stringify({
    text, first, second, third: "the third passphrase",
    firstLock: lockOf(key, []), firstNote: await sealSecureNote(text, key),
    secondLock: lockOf(change.key, change.previousKeys), secondNote: await sealSecureNote("later", change.key),
    thirdLock: lockOf(third.key, third.previousKeys), proofSecret: change.proofSecret,
  }, null, 2))
}
