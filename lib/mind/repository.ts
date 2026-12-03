import { z } from "zod"
import { categorySchema, confidenceSchema, evidenceRecordSchema, id, sourceSchema, timestamp, type EvidenceRecord } from "./evidence.ts"
import { hasUsableEvidence, memorySchema, type MemoryRecord, type PlannedMemoryTransition } from "./lifecycle.ts"
import { privacySchema, redactText } from "./privacy.ts"

const hitSchema = z.strictObject({ memory: memorySchema, evidence: z.array(evidenceRecordSchema).min(1).max(32) })
export type RetrievalHit = z.infer<typeof hitSchema>
const dateWindow = { collectedFrom: timestamp.optional(), collectedBefore: timestamp.optional() }
const evidenceFilters = {
  evidenceId: id.optional(), category: categorySchema.optional(), source: sourceSchema.optional(),
  ...dateWindow,
  verification: evidenceRecordSchema.shape.verification.optional(),
  review: evidenceRecordSchema.shape.review.optional(),
  confidence: z.enum(["unassessed", "low", "medium", "high"] satisfies (z.infer<typeof confidenceSchema>["level"])[]).optional(),
  privacy: privacySchema.optional(),
}
const retrievalQuerySchema = z.strictObject({
  ...evidenceFilters,
  keyword: z.string().trim().min(1).max(120).optional(),
  limit: z.number().int().min(1).max(100),
}).refine((q) => !q.collectedFrom || !q.collectedBefore || Date.parse(q.collectedFrom) < Date.parse(q.collectedBefore))
export type RetrievalQuery = z.infer<typeof retrievalQuerySchema>
export type EvidenceQuery = Omit<RetrievalQuery, "keyword">
export type WriteResult = "saved" | "conflict"
export type RetentionWork = { readonly id: string; readonly revision: number; readonly dueAt: string }

export interface EvidenceRepository {
  getEvidence(id: string): Promise<EvidenceRecord | null>
  queryEvidence(filter: EvidenceQuery): Promise<readonly EvidenceRecord[]>
  /** Insert an unchecked and unreviewed candidate from an authorized source.
   * Reject reviewed state on insert; persist lineage and relationships alongside it.
   */
  appendEvidence(record: EvidenceRecord): Promise<WriteResult>
  /** Atomically append a validated integrity/review event only if the previous version matches. */
  appendEvidenceRevision(previous: EvidenceRecord, next: EvidenceRecord): Promise<WriteResult>
}

export interface ApprovedMemorySource {
  /**
   * Read one current state per memory, in one consistent snapshot. Match the keyword
   * against approved, sanitized local content only. Never return working context.
   */
  findApproved(query: RetrievalQuery, asOf: string): Promise<readonly RetrievalHit[]>
}

export interface MemoryRepository extends ApprovedMemorySource {
  getMemory(id: string): Promise<MemoryRecord | null>
  /** Insert revision 1 in proposed state only. */
  saveProposal(proposal: MemoryRecord): Promise<WriteResult>
  /** Future privileged adapter only: requires specific Heart authorization at the write boundary.
   * Atomically check the expected revision/current evidence, commit a new revision and record the review.
   */
  applyReviewedTransition(plan: PlannedMemoryTransition): Promise<WriteResult>
  listDueRetention(asOf: string, limit: number): Promise<readonly RetentionWork[]>
}

export type RetrievalResult =
  | { readonly status: "ok"; readonly hits: readonly RetrievalHit[] }
  | { readonly status: "invalid_query" | "unavailable" }

function matches(record: EvidenceRecord, q: RetrievalQuery): boolean {
  const time = Date.parse(record.collectedAt)
  return (!q.evidenceId || record.id === q.evidenceId) &&
    (!q.category || record.category === q.category) &&
    (!q.source || (record.source.type === q.source.type && record.source.id === q.source.id)) &&
    (!q.collectedFrom || time >= Date.parse(q.collectedFrom)) &&
    (!q.collectedBefore || time < Date.parse(q.collectedBefore)) &&
    (!q.verification || record.verification === q.verification) &&
    (!q.review || record.review === q.review) &&
    (!q.confidence || record.confidence.level === q.confidence) &&
    (!q.privacy || record.privacy === q.privacy)
}

/** Internal read boundary; enable a consumer only after a separate Heart-scoped read decision. */
export function createMindReader(source: ApprovedMemorySource, clock: () => number = Date.now) {
  return async (input: unknown): Promise<RetrievalResult> => {
    const query = retrievalQuerySchema.safeParse(input)
    if (!query.success || (query.data.keyword && redactText(query.data.keyword, "internal").status !== "unchanged")) {
      return { status: "invalid_query" }
    }
    // Private, unknown, and unreviewed evidence is never retrieved by this reader.
    if ((query.data.privacy && query.data.privacy !== "public" && query.data.privacy !== "internal") ||
        (query.data.review && query.data.review !== "approved")) return { status: "ok", hits: [] }
    try {
      const now = clock()
      const rows = await source.findApproved(query.data, new Date(now).toISOString())
      if (!Array.isArray(rows) || rows.length > query.data.limit) return { status: "unavailable" }
      const parsed = z.array(hitSchema).safeParse(rows)
      if (!parsed.success || new Set(parsed.data.map((row) => row.memory.id)).size !== parsed.data.length) {
        return { status: "unavailable" }
      }
      const end = clock()
      if (!Number.isFinite(end) || end < now) return { status: "unavailable" }
      const at = new Date(end).toISOString()
      return { status: "ok", hits: parsed.data.filter(({ memory, evidence }) =>
        memory.state === "active" && Date.parse(memory.updatedAt) <= now &&
        Date.parse(memory.retention.expiresAt) > end &&
        hasUsableEvidence(memory, evidence, at) &&
        evidence.every((entry) => Date.parse(entry.history.at(-1)!.at) <= now &&
          (!query.data.privacy || entry.privacy === query.data.privacy)) &&
        evidence.some((entry) => matches(entry, query.data))) }
    } catch {
      return { status: "unavailable" }
    }
  }
}
