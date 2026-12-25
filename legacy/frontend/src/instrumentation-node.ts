// Node-only startup work, loaded from instrumentation.ts behind a positive
// NEXT_RUNTIME === 'nodejs' check so the Edge bundle tree-shakes it.
// Runs once when the server process starts (both `next start` and the
// standalone start.js), after the Docker entrypoint has applied migrations.
// The rest of this work is in the Go server now.

import { Agent, setGlobalDispatcher } from 'undici'

import { loadKeyring, startKeyringHeartbeat } from '@/lib/crypto/keyring/keyring'

export async function registerNode(): Promise<void> {
  // undici 8 negotiates HTTP/2 through ALPN by default. Every hypervisor API we
  // call was only ever exercised over HTTP/1.1, so the process-wide dispatcher
  // behind every `request()` without an explicit one stays on h1; the explicit
  // Agents in lib/ pin `allowH2: false` themselves.
  setGlobalDispatcher(new Agent({ allowH2: false }))

  if (process.env.DEMO_MODE === 'true') return

  // The data keys must be in memory before anything decrypts. A failure keeps
  // the boot going on the legacy key; the heartbeat retries every 30 s.
  try {
    await loadKeyring()
  } catch (err) {
    console.error('[startup] keyring load failed:', (err as Error).message)
  }
  startKeyringHeartbeat()
}
