export const runtime = 'nodejs'

import { NextResponse } from 'next/server'
import { PERMISSIONS } from '@/lib/rbac'
import { requireK8sClusterPermission, requireK8sTenantPermission } from '@/lib/k8s/requireK8sPermission'
import { resolveStrictTenant } from '@/lib/k8s/strictTenant'
import { getClusterWithCredential } from '@/lib/k8s/repository'
import { credToInput } from '@/lib/k8s/orchestrator'
import { getPrincipal } from '@/lib/auth/principal'
import { applyEtcdSettings } from '@/lib/k8s/provisionOrchestrator'
import { orchestratorFailure, failureBody } from '@/lib/k8s/provision/orchestratorStatus'
import { deleteEtcdS3Secret, writeEtcdS3Secret } from '@/lib/k8s/server/etcdOps'
import { ETCD_DISTROS, saveEtcdSettings, validCron, validRetention } from '@/lib/k8s/etcd/settings'
import { getTargetWithSecret } from '@/lib/backups/targets'
import { clusterFolder } from '@/lib/backups/s3'
import { audit } from '@/lib/audit'
import { withAudit } from '@/lib/audit/withAudit'

type Ctx = { params: Promise<{ id: string }> }

/** Why the cluster's etcd is not driven by ProxCenter, or null when it is. */
function unsupported(row: { source: string; distro: string; provisioningRunId: string | null }): 'imported' | 'distro' | null {
  if (row.source !== 'deployed' || !row.provisioningRunId) return 'imported'
  return ETCD_DISTROS.has(row.distro) ? null : 'distro'
}

/**
 * Applies the snapshot settings: schedule, how many are kept on each server
 * and on S3, and the S3 target (null: on the servers only). The target goes
 * to the cluster as a Secret the servers read at each snapshot, then the
 * orchestrator writes the settings on each server and restarts them one by
 * one (phase etcd-settings).
 */
async function handlePut(req: Request, ctx: Ctx) {
  const { id } = await ctx.params
  const denied = await requireK8sClusterPermission(PERMISSIONS.K8S_MANAGE, id)
  if (denied) return denied
  const tenant = await resolveStrictTenant()
  if (!tenant.ok) return tenant.response
  const found = await getClusterWithCredential(tenant.tenantId, id)
  if (!found) return NextResponse.json({ error: 'Cluster not found' }, { status: 404 })
  if (unsupported(found.row)) return NextResponse.json({ error: 'etcd_unsupported' }, { status: 409 })

  const body = (await req.json().catch(() => null)) as Record<string, unknown> | null
  const scheduleCron = typeof body?.scheduleCron === 'string' ? body.scheduleCron.trim().split(/\s+/).join(' ') : ''
  const { retention, s3Retention } = body ?? {}
  const targetId = typeof body?.targetId === 'string' && body.targetId ? body.targetId : null
  // The storages are the organization's: putting one's keys into a cluster
  // takes whoever manages Kubernetes in the organization, as listing them does.
  if (targetId) {
    const notTenantWide = await requireK8sTenantPermission(PERMISSIONS.K8S_MANAGE)
    if (notTenantWide) return notTenantWide
  }
  if (!validCron(scheduleCron) || !validRetention(retention) || !validRetention(s3Retention)) {
    return NextResponse.json({ error: 'invalid_settings' }, { status: 400 })
  }
  const target = targetId ? await getTargetWithSecret(tenant.tenantId, targetId) : null
  if (targetId && !target) return NextResponse.json({ error: 'target_not_found' }, { status: 404 })

  const input = credToInput({ clusterId: id, credentialVersion: found.row.credentialVersion, cred: found.credential })
  if (target) {
    const written = await writeEtcdS3Secret(input, {
      endpoint: target.endpoint, bucket: target.bucket, folder: clusterFolder(target.folder, found.row.name, id), region: target.region,
      insecure: target.insecure, skipTlsVerify: target.skipTlsVerify, accessKey: target.accessKey, secretKey: target.secretKey, retention: s3Retention as number,
    })
    if (written.conflict) return NextResponse.json({ error: 'secret_conflict' }, { status: 409 })
    if (!written.ok) return NextResponse.json({ error: 'cluster_unreachable', code: written.errorCode }, { status: 502 })
  } else {
    await deleteEtcdS3Secret(input)
  }

  const settings = { scheduleCron, retention: retention as number, s3Retention: s3Retention as number, targetId }
  const started = await applyEtcdSettings(found.row.provisioningRunId as string, { scheduleCron, retention: retention as number, s3: !!target })
  const failure = started.ok ? null : orchestratorFailure(started.error)
  const p = await getPrincipal()
  if (!failure) await saveEtcdSettings(tenant.tenantId, id, settings, p.ok ? (p.principal?.userId ?? null) : null)
  await audit({
    action: 'update', category: 'k8s', resourceType: 'kubernetesEtcdSettings', resourceId: id, resourceName: found.row.name,
    status: failure ? 'failure' : 'success', details: { ...settings, target: target?.name ?? null, ...(failure ? { error: failure.code } : {}) },
  })
  if (failure) return NextResponse.json(failureBody(failure), { status: failure.status })
  return NextResponse.json({ status: started.value!.status }, { status: 202 })
}

export const PUT = withAudit({ category: 'k8s', resourceType: 'kubernetesEtcdSettings', resourceParam: 'id' }, handlePut)
