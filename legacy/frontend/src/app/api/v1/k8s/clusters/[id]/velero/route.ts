export const runtime = 'nodejs'

import { NextResponse } from 'next/server'
import { PERMISSIONS } from '@/lib/rbac'
import { requireK8sTenantPermission } from '@/lib/k8s/requireK8sPermission'
import { getPrincipal } from '@/lib/auth/principal'
import { getTargetWithSecret } from '@/lib/backups/targets'
import { getHelmOperation, startHelmInstall } from '@/lib/k8s/helm/actions'
import { getVeleroSettings, saveVeleroSettings, type VeleroSettingsView } from '@/lib/k8s/velero/settings'
import { detectVelero, writeVeleroSecret, type VeleroDetection } from '@/lib/k8s/velero/ops'
import { VELERO_BRICK, veleroCredentialsFile, veleroPrefix, veleroValues } from '@/lib/k8s/velero/values'
import { audit } from '@/lib/audit'
import { withAudit } from '@/lib/audit/withAudit'
import { veleroAccess } from './shared'

type Ctx = { params: Promise<{ id: string }> }

/**
 * An install under way: the Helm operation's outcome, recorded once it ends.
 * The orchestrator keeps its operations in memory: one it no longer knows
 * (restarted, or pruned) is judged by the cluster, installed when
 * ProxCenter's Velero runs, failed otherwise.
 */
async function follow(tenantId: string, clusterId: string, s: VeleroSettingsView | null, d: VeleroDetection | null): Promise<VeleroSettingsView | null> {
  if (!s || s.status !== 'installing' || !s.operationId) return s
  const op = await getHelmOperation(s.operationId)
  if (op.ok && op.value.status === 'running') return s
  if (!op.ok && op.status !== 404) return s
  const done = op.ok ? op.value.status === 'succeeded' : d?.present === 'proxcenter' && d.ready
  const error = done ? null : op.ok ? (op.value.error ?? 'install failed') : 'operation_lost'
  const next = { targetId: s.target.id, status: done ? 'installed' as const : 'failed' as const, operationId: s.operationId, error }
  await saveVeleroSettings(tenantId, clusterId, next, null)
  return { ...s, status: next.status, error: next.error }
}

/**
 * Installs Velero on a storage of the organization ({ targetId }), or moves
 * it to another one: the S3 keys go into a Secret of the cluster first, then
 * the orchestrator installs or upgrades the embedded chart pointed at the
 * cluster's own folder. Never touches a Velero installed elsewhere.
 */
async function handlePut(req: Request, ctx: Ctx) {
  const { id } = await ctx.params
  const r = await veleroAccess(id, PERMISSIONS.K8S_MANAGE, [PERMISSIONS.BACKUP_VIEW])
  if (r.denied) return r.denied
  // The storages are the organization's: putting one's keys into a cluster
  // takes whoever manages Kubernetes in the organization, as listing them does.
  const notTenantWide = await requireK8sTenantPermission(PERMISSIONS.K8S_MANAGE)
  if (notTenantWide) return notTenantWide
  const { tenantId, clusterName, found, input } = r.access!
  const body = await req.json().catch(() => null)
  const targetId = typeof body?.targetId === 'string' && body.targetId ? body.targetId : null
  if (!targetId) return NextResponse.json({ error: 'invalid_request' }, { status: 400 })

  const detected = await detectVelero(input)
  if (!detected.ok) return NextResponse.json({ error: 'cluster_unreachable' }, { status: 502 })
  const current = await follow(tenantId, id, await getVeleroSettings(id), detected.value!)
  if (current?.status === 'installing') return NextResponse.json({ error: 'velero_busy' }, { status: 409 })
  const target = await getTargetWithSecret(tenantId, targetId)
  if (!target) return NextResponse.json({ error: 'target_not_found' }, { status: 404 })
  if (detected.value!.present === 'foreign') return NextResponse.json({ error: 'velero_foreign' }, { status: 409 })

  const p = await getPrincipal()
  const by = p.ok ? (p.principal?.userId ?? null) : null
  const auditBase = { action: 'update' as const, category: 'k8s' as const, resourceType: 'kubernetesVelero', resourceId: id, resourceName: clusterName }
  const written = await writeVeleroSecret(input, veleroCredentialsFile(target.accessKey, target.secretKey))
  if (!written.ok) {
    await audit({ ...auditBase, status: 'failure', details: { target: target.name, error: written.conflict ? 'secret_conflict' : written.errorCode } })
    if (written.conflict) return NextResponse.json({ error: 'secret_conflict' }, { status: 409 })
    return NextResponse.json({ error: 'cluster_unreachable' }, { status: 502 })
  }
  const started = await startHelmInstall(id, found.credential, VELERO_BRICK, veleroValues(target, veleroPrefix(target.folder, clusterName, id)), [])
  await audit({ ...auditBase, status: started.ok ? 'success' : 'failure', details: { target: target.name, ...(started.ok ? {} : { error: started.code }) } })
  if (!started.ok) return NextResponse.json({ error: started.code }, { status: started.status >= 400 ? started.status : 502 })
  await saveVeleroSettings(tenantId, id, { targetId: target.id, status: 'installing', operationId: started.value.id, error: null }, by)
  return NextResponse.json({ status: 'installing' }, { status: 202 })
}

export const PUT = withAudit({ category: 'k8s', resourceType: 'kubernetesVelero', resourceParam: 'id' }, handlePut)
