// GET    /api/v1/sla/policies/{id}?period=30d   the policy, its summary and one result per guest, named, with its connection's name
// Changing and deleting a policy is in Go. This read stays until Phase 3.
//
// A policy of another tenant is a 404, like a missing one.

import { NextResponse } from 'next/server'

import { prisma } from '@/lib/db/prisma'
import { requireSlaRead } from '@/lib/availability/guard'
import { availabilityErrorResponse, codeResponse, notFound } from '@/lib/availability/orchestrator'
import { parsePeriod, periodBounds } from '@/lib/availability/period'
import {
  evaluatePolicy,
  isRowId,
  policyView,
  withGuestNames,
} from '@/lib/availability/policies'
import { getTenantPrisma } from '@/lib/tenant'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

type Ctx = { params: Promise<{ id: string }> }

export async function GET(request: Request, ctx: Ctx) {
  try {
    const access = await requireSlaRead()
    if (access.denied) return access.denied

    const { id } = await ctx.params
    if (!isRowId(id)) return notFound()
    const period = parsePeriod(new URL(request.url).searchParams.get('period'), '30d')
    if (period === null) return codeResponse('invalid_period', 400)

    const row = await getTenantPrisma(access.tenantId).slaPolicy.findFirst({ where: { id } })
    if (!row) return notFound()

    const now = new Date()
    const evaluation = await evaluatePolicy({ tenantId: access.tenantId, scope: access.scope }, id, period, now)
    const { from, to } = periodBounds(period, now)
    const connectionIds = [...new Set(evaluation.results.map(r => r.ref.connection_id))]
    const [results, connections] = await Promise.all([
      withGuestNames(access.scope, evaluation.results),
      prisma.connection.findMany({ where: { id: { in: connectionIds } }, select: { id: true, name: true } }),
    ])

    return NextResponse.json({
      policy: policyView(row),
      period,
      from,
      to,
      results,
      connectionNames: Object.fromEntries(connections.map(c => [c.id, c.name])),
      summary: evaluation.summary,
    })
  } catch (e) {
    return availabilityErrorResponse(e, 'get policy')
  }
}
