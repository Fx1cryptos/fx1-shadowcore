import { z } from "zod"
import { confidenceSchema, evidenceRecordSchema, id, isUsableEvidence, retentionSchema, timestamp } from "./evidence.ts"

const stateSchema = z.enum(["proposed", "pending_review", "approved", "active", "rejected", "superseded", "revoked", "expired", "deletion_scheduled", "deleted"])
const event = z.enum(["submit", "approve", "activate", "change_confidence", "reject", "supersede", "revoke", "expire", "request_deletion", "confirm_deletion"])
const memoryReference = z.strictObject({ id, revision: z.number().int().positive().max(Number.MAX_SAFE_INTEGER) })
const reviewEvent = z.strictObject({
  action: event, at: timestamp, decisionId: id, revision: memoryReference.shape.revision,
  confidence: confidenceSchema.optional(),
})

export const memorySchema = z.strictObject({
  ...memoryReference.shape,
  scope: z.literal("persistent_memory"),
  state: stateSchema,
  evidenceIds: z.array(id).max(32),
  confidence: confidenceSchema,
  retention: retentionSchema,
  createdAt: timestamp,
  updatedAt: timestamp,
  replacement: memoryReference.optional(),
  deletionRequestedAt: timestamp.optional(),
  deletedAt: timestamp.optional(),
  history: z.array(reviewEvent),
}).refine((record) => {
  const { deletedAt, deletionRequestedAt, state, evidenceIds, history, replacement } = record
  let cursor: z.infer<typeof stateSchema> = "proposed"
  for (const entry of history) {
    const expired = Date.parse(entry.at) >= Date.parse(record.retention.expiresAt)
    if (!allows(entry.action, cursor) || (entry.action === "expire" && !expired) ||
        (requiresUnexpired(entry.action) && expired)) return false
    cursor = stateAfter(entry.action)
  }
  const confidence = state === "deleted" ? undefined : history.findLast((e) => e.confidence)?.confidence
  return Date.parse(record.createdAt) <= Date.parse(record.updatedAt) &&
    Date.parse(record.createdAt) < Date.parse(record.retention.expiresAt) &&
    history.every((e, i) => Date.parse(e.at) >= Date.parse(i === 0 ? record.createdAt : history[i - 1].at) &&
      e.revision === i + 2 && (e.action === "change_confidence") === (e.confidence !== undefined)) &&
    new Set(history.map((e) => e.decisionId)).size === history.length &&
    record.revision === history.length + 1 && record.updatedAt === (history.at(-1)?.at ?? record.createdAt) &&
    state === cursor && record.confidence.level === (confidence?.level ?? "unassessed") &&
    (!confidence || !("assessmentId" in confidence) || ("assessmentId" in record.confidence &&
      record.confidence.assessmentId === confidence.assessmentId)) &&
    new Set(evidenceIds).size === evidenceIds.length &&
    (state === "deleted" ? evidenceIds.length === 0 : evidenceIds.length > 0) &&
    (state === "deleted") === (deletedAt !== undefined) &&
    (state === "deleted" || state === "deletion_scheduled") === (deletionRequestedAt !== undefined) &&
    (!deletionRequestedAt || history.some((e) => e.action === "request_deletion" && e.at === deletionRequestedAt)) &&
    (!deletedAt || deletedAt === record.updatedAt) &&
    (replacement !== undefined) === history.some((e) => e.action === "supersede") &&
    (!replacement || replacement.id !== record.id)
}, "Inconsistent memory lifecycle")

export type MemoryRecord = z.infer<typeof memorySchema>
export interface WorkingContext {
  readonly scope: "working_context"
  readonly evidenceIds: readonly string[]
  readonly expiresAt: string
}

const proposal = z.strictObject({ id, evidenceIds: z.array(id).min(1).max(32), retention: retentionSchema, createdAt: timestamp })
const base = { at: timestamp, decisionId: id }
const transitionSchema = z.discriminatedUnion("action", [
  z.strictObject({ ...base, action: z.enum(["submit", "approve", "activate", "reject", "revoke", "expire", "request_deletion", "confirm_deletion"]) }),
  z.strictObject({ ...base, action: z.literal("change_confidence"), confidence: confidenceSchema }),
  z.strictObject({ ...base, action: z.literal("supersede"), replacement: memoryReference }),
])

const targets: Readonly<Record<z.infer<typeof event>, z.infer<typeof stateSchema>>> = {
  submit: "pending_review", approve: "approved", activate: "active", change_confidence: "pending_review",
  reject: "rejected", supersede: "superseded", revoke: "revoked", expire: "expired",
  request_deletion: "deletion_scheduled", confirm_deletion: "deleted",
}
function stateAfter(action: z.infer<typeof event>) { return targets[action] }

const from: Readonly<Record<z.infer<typeof event>, readonly z.infer<typeof stateSchema>[]>> = {
  submit: ["proposed"], approve: ["pending_review"], activate: ["approved"],
  change_confidence: ["pending_review"], reject: ["pending_review"], supersede: ["active"],
  revoke: ["approved", "active", "superseded"], expire: ["proposed", "pending_review", "approved", "active"],
  request_deletion: ["proposed", "pending_review", "approved", "active", "rejected", "superseded", "revoked", "expired"],
  confirm_deletion: ["deletion_scheduled"],
}

function requiresUnexpired(action: z.infer<typeof event>) {
  return ["submit", "approve", "activate", "change_confidence", "supersede"].includes(action)
}

function allows(action: z.infer<typeof event>, current: z.infer<typeof stateSchema>) {
  return from[action].includes(current)
}

export function createMemoryProposal(input: unknown): MemoryRecord | undefined {
  const parsed = proposal.safeParse(input)
  if (!parsed.success) return undefined
  const result = memorySchema.safeParse({
    ...parsed.data, updatedAt: parsed.data.createdAt, revision: 1, scope: "persistent_memory",
    state: "proposed", confidence: { level: "unassessed" }, history: [],
  })
  return result.success ? result.data : undefined
}

export function hasUsableEvidence(memory: MemoryRecord, inputs: unknown, at: string): boolean {
  const evidence = z.array(evidenceRecordSchema).max(32).safeParse(inputs)
  if (!evidence.success || evidence.data.length !== memory.evidenceIds.length) return false
  const lookup = new Map(evidence.data.map((item) => [item.id, item]))
  const visiting = new Set<string>()
  const checked = new Set<string>()
  function usable(ref: string): boolean {
    if (checked.has(ref)) return true
    const record = lookup.get(ref)
    if (!record || visiting.has(ref) || !isUsableEvidence(record, at)) return false
    visiting.add(ref)
    if (record.lineage.type === "derived" && !record.lineage.parentIds.every((parentId) => {
      const parent = lookup.get(parentId)
      return parent !== undefined && (record.privacy !== "public" || parent.privacy === "public") && usable(parentId)
    })) return false
    if (record.kind === "verified_fact") {
      // Corroboration must be current in the same snapshot, not just cited historically.
      const relation = record.history.findLast((e) => e.event === "review_approved")?.corroborationId
      const support = relation ? lookup.get(relation) : undefined
      if (!support || support.kind !== "observation" || support.lineage.type !== "original" ||
          support.source.id === record.source.id || !usable(support.id)) return false
    }
    visiting.delete(ref)
    checked.add(ref)
    return true
  }
  return memory.evidenceIds.length > 0 && lookup.size === memory.evidenceIds.length && memory.evidenceIds.every(usable)
}

export interface PlannedMemoryTransition {
  readonly expectedRevision: number
  readonly next: MemoryRecord
}

/** Pure plan, not a receipt or permission. No adapter can be called from here. */
export function planMemoryTransition(
  input: unknown, command: unknown, context?: { evidence?: unknown; replacement?: unknown },
): PlannedMemoryTransition | undefined {
  const memory = memorySchema.safeParse(input)
  const review = transitionSchema.safeParse(command)
  if (!memory.success || !review.success) return undefined
  const prev = memory.data
  const op = review.data
  const expired = Date.parse(op.at) >= Date.parse(prev.retention.expiresAt)
  if (Date.parse(op.at) < Date.parse(prev.updatedAt) || !allows(op.action, prev.state) ||
      prev.history.some((e) => e.decisionId === op.decisionId) ||
      (op.action === "expire" && !expired)) return undefined
  if (requiresUnexpired(op.action) && expired) return undefined
  if (["approve", "activate", "change_confidence"].includes(op.action) &&
      !hasUsableEvidence(prev, context?.evidence, op.at)) return undefined
  if (op.action === "supersede") {
    const target = memorySchema.safeParse(context?.replacement)
    if (!target.success || target.data.id !== op.replacement.id || target.data.id === prev.id ||
        target.data.revision !== op.replacement.revision || target.data.state !== "active" ||
        Date.parse(target.data.updatedAt) > Date.parse(op.at) || Date.parse(target.data.retention.expiresAt) <= Date.parse(op.at) ||
        !hasUsableEvidence(target.data, context?.evidence, op.at)) return undefined
  }
  const revision = prev.revision + 1
  const result = memorySchema.safeParse({
    ...prev, revision, updatedAt: op.at, state: stateAfter(op.action),
    ...(op.action === "change_confidence" ? { confidence: op.confidence } : {}),
    ...(op.action === "supersede" ? { replacement: op.replacement } : {}),
    ...(op.action === "request_deletion" ? { deletionRequestedAt: op.at } : {}),
    ...(op.action === "confirm_deletion" ? { deletedAt: op.at, evidenceIds: [], confidence: { level: "unassessed" } } : {}),
    history: [...prev.history, { action: op.action, at: op.at, decisionId: op.decisionId, revision,
      ...(op.action === "change_confidence" ? { confidence: op.confidence } : {}) }],
  })
  return result.success ? { expectedRevision: prev.revision, next: result.data } : undefined
}
