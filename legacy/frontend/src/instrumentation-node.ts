// Node-only startup work, loaded from instrumentation.ts behind a positive
// NEXT_RUNTIME === 'nodejs' check so the Edge bundle tree-shakes it.
// Runs once when the server process starts (both `next start` and the
// standalone start.js), after the Docker entrypoint has applied migrations.
// Most of this work is in the Go server now.

import { Agent, setGlobalDispatcher } from 'undici'

import { startUserAccessSweeper } from '@/lib/k8s/userAccess/sweeper'
import { startRelayRetentionSweeper } from '@/lib/k8s/relay/retention'
import { prisma } from '@/lib/db/prisma'
import { getTrustedProxies } from '@/lib/net/clientIp'
import { startBatchPump } from '@/lib/migration/batch-scheduler'
import { resolveInstanceId, sweepOrphanedMigrationJobs } from '@/lib/migration/orphan-sweep'
import { cleanupOrphanedWarmSources } from '@/lib/migration/warm/orphan-cleanup'
import { startOrchestratorAuditRelay } from '@/lib/syslog/orchestratorRelay'
import { loadKeyring, startKeyringHeartbeat } from '@/lib/crypto/keyring/keyring'

export async function registerNode(): Promise<void> {
  // undici 8 negotiates HTTP/2 through ALPN by default. Every hypervisor API we
  // call was only ever exercised over HTTP/1.1, so the process-wide dispatcher
  // behind every `request()` without an explicit one stays on h1; the explicit
  // Agents in lib/ pin `allowH2: false` themselves (see lib/http/insecure-fetch.ts).
  setGlobalDispatcher(new Agent({ allowH2: false }))

  globalThis.__proxcenterTrustedProxies = getTrustedProxies

  if (process.env.DEMO_MODE === 'true') return

  // The data keys must be in memory before anything decrypts (the PBS
  // secret sealing below, the TLS key, every connection). A failure keeps
  // the boot going on the legacy key; the heartbeat retries every 30 s.
  try {
    await loadKeyring()
  } catch (err) {
    console.error('[startup] keyring load failed:', (err as Error).message)
  }
  startKeyringHeartbeat()

  try {
    const swept = await sweepOrphanedMigrationJobs({ prisma, instanceId: resolveInstanceId() })
    if (swept.total > 0) {
      console.log(`[startup] orphaned migration jobs failed: owned=${swept.owned} foreign=${swept.foreign}`)
      // A warm run killed by the restart could not clean its source VM (warm
      // snapshot, CBT it enabled). Done in the background: it talks to vSphere
      // and boot must not wait on, or fail with, a source host.
      void cleanupOrphanedWarmSources(swept.jobIds).catch(err => console.error('[startup] warm source cleanup failed (non-fatal):', err))
    }
  } catch (err) {
    // Boot must never depend on the sweep: the rows stay non-terminal and the
    // next boot retries.
    console.error('[startup] orphaned migration sweep failed (non-fatal):', err)
  }

  try {
    // Keeps the personal kubectl accesses in step with the rights of their
    // users (an assignment that expires, an SSO sync, a token past its
    // lifetime). One empty read per pass when nobody holds an access.
    startUserAccessSweeper()
  } catch (err) {
    console.error('[startup] Kubernetes user access sweeper failed to start (non-fatal):', err)
  }

  try {
    // The kubectl relay's ended sessions kept as long as each cluster says.
    // One replica purges, under a lease.
    startRelayRetentionSweeper()
  } catch (err) {
    console.error('[startup] kubectl relay retention sweeper failed to start (non-fatal):', err)
  }

  try {
    // Bulk migrations (roadmap#53): starts the queued jobs of every running
    // batch, so a batch carries on after this restart and without the
    // browser that launched it. Every replica starts it; a database lease
    // lets exactly one of them pump.
    startBatchPump()
  } catch (err) {
    // Boot must never depend on this: the batches stay queued and the next
    // job end, resume or boot pumps them.
    console.error('[startup] migration batch pump failed to start (non-fatal):', err)
  }

  try {
    // Audit rows the Go orchestrator writes (DRS, rolling updates, drains,
    // replication, #1105) reach the syslog destinations through this relay.
    // Every replica starts it; a row lock on the cursor lets one forward.
    startOrchestratorAuditRelay()
  } catch (err) {
    // Boot must never depend on this: the rows stay in the database and the
    // next boot resumes from the cursor.
    console.error('[startup] orchestrator audit relay failed to start (non-fatal):', err)
  }
}
