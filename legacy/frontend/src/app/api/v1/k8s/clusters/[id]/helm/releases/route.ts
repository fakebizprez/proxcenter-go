export const runtime = 'nodejs'

import { withPublicApiGuard } from '@/lib/api-tokens/routeGuard'
import { withAudit } from '@/lib/audit/withAudit'
import { handleReleaseWrite } from '@/lib/k8s/helm/releaseWrite'

type Ctx = { params: Promise<{ id: string }> }

/**
 * Starts `helm install` of a catalog chart, in the orchestrator; 202 with the
 * operation to follow. The body's values are the editor's whole values.yaml:
 * only their delta against the chart's defaults is sent.
 */
async function handlePost(req: Request, ctx: Ctx) {
  const { id } = await ctx.params
  return handleReleaseWrite(req, 'install', { id })
}

// The handler audits every outcome itself, without the values: withAudit never writes its own row (which would keep the body).
export const POST = withAudit({ category: 'k8s', resourceType: 'kubernetesHelmRelease' }, withPublicApiGuard("k8s-helm-release-install", handlePost))
