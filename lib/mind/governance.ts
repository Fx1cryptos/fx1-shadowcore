import { operationSchema } from "../heart/contracts.ts"
import type { Decision, HeartAuthorizer } from "../heart/policy.ts"

export interface MindReviewScope {
  readonly record: "evidence" | "memory"
  readonly recordId: string
  readonly revision: number
  readonly decisionId: string
  readonly approvalId: string
}

/** No existing Heart operation grants Mind review. Never substitute heart.read. */
export async function checkMindReviewAuthority(
  request: Request, scope: MindReviewScope, authorize?: HeartAuthorizer,
): Promise<Decision> {
  const operation = operationSchema.safeParse({
    action: "mind.review", record: scope.record, recordId: scope.recordId,
    revision: scope.revision, decisionId: scope.decisionId, approvalId: scope.approvalId,
  })
  if (!operation.success) return { allowed: false, reason: "invalid_operation" }
  if (!authorize) return { allowed: false, reason: "unavailable" }
  try {
    return await authorize(request, operation.data)
  } catch {
    return { allowed: false, reason: "unavailable" }
  }
}
