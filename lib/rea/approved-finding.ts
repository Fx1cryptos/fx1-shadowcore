import { z } from "zod"

const finding = z.object({
  id: z.uuid(),
  revision: z.number().int().positive(),
  observation: z.enum(["configuration_review", "inventory_review", "evidence_quality"]),
  severity: z.enum(["informational", "low", "moderate", "high"]),
  observedAt: z.iso.datetime(),
  confidence: z.number().min(0).max(1),
})

const approval = z.object({
  findingId: z.uuid(),
  revision: z.number().int().positive(),
  approvedAt: z.iso.datetime(),
  state: z.literal("approved"),
})

/**
 * Projection for a future FX1 AI consumer. The approval must be loaded by
 * a trusted server caller after an operator has approved this exact revision.
 * No endpoint, model call, or persistence is attached to this projection.
 */
export function prepareApprovedReaFinding(findingInput: unknown, trustedApproval: unknown) {
  const parsed = finding.safeParse(findingInput)
  const review = approval.safeParse(trustedApproval)
  if (!parsed.success || !review.success) return undefined
  const item = parsed.data
  if (review.data.findingId !== item.id || review.data.revision !== item.revision ||
      Date.parse(review.data.approvedAt) < Date.parse(item.observedAt)) return undefined

  return {
    source: "rea" as const,
    findingId: item.id,
    revision: item.revision,
    approvalState: review.data.state,
    sourceRef: `rea:finding:${item.id}:${item.revision}`,
    observation: item.observation,
    severity: item.severity,
    confidence: item.confidence,
    observedAt: item.observedAt,
    approvedAt: review.data.approvedAt,
  }
}
