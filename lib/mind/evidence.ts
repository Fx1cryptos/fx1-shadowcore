import { createHash, timingSafeEqual } from "node:crypto"
import { z } from "zod"
import { privacySchema } from "./privacy.ts"

export const id = z.uuid()
export const timestamp = z.iso.datetime() // UTC only
const time = Date.parse
export const categorySchema = z.enum(["assessment", "threat_intelligence", "rea", "application", "operator", "visual", "audio", "document"])
export const sourceSchema = z.strictObject({
  type: z.enum(["assessment_import", "threat_provider", "rea_projection", "application_event", "operator_submission", "device_capture"]),
  id,
})
export const confidenceSchema = z.discriminatedUnion("level", [
  z.strictObject({ level: z.literal("unassessed") }),
  z.strictObject({ level: z.enum(["low", "medium", "high"]), assessmentId: id }),
])
export const retentionSchema = z.strictObject({
  classification: z.enum(["short_lived", "standard", "restricted"]),
  expiresAt: timestamp,
})

const candidateKind = z.enum(["unverified_claim", "observation", "inference", "recommendation", "unknown"])
const lineage = z.discriminatedUnion("type", [
  z.strictObject({ type: z.literal("original"), artifactId: id }),
  z.strictObject({ type: z.literal("derived"), parentIds: z.array(id).min(1).max(16) }),
])
const digestSchema = z.strictObject({ algorithm: z.literal("sha256"), hex: z.string().regex(/^[a-f0-9]{64}$/) })
const reviewSchema = z.enum(["unreviewed", "approved", "rejected"])
const verificationSchema = z.enum(["unverified", "verified", "refuted"])
const historyEvent = z.strictObject({
  event: z.enum(["recorded", "integrity_verified", "integrity_mismatch", "integrity_unavailable", "review_approved", "review_rejected"]),
  at: timestamp,
  reviewId: id.optional(),
  corroborationId: id.optional(),
})
const metadata = {
  id,
  category: categorySchema,
  contentType: z.enum(["text/plain", "application/json", "application/pdf", "image/png", "image/jpeg", "audio/wav", "application/octet-stream"]),
  source: sourceSchema,
  collectedAt: timestamp,
  createdAt: timestamp,
  collectionMethod: z.enum(["import", "passive_read", "operator_submission", "authorized_capture", "derivation"]),
  origin: z.discriminatedUnion("type", [
    z.strictObject({ type: z.literal("subsystem"), id: z.enum(["assessment", "threat_intelligence", "rea", "mind", "application", "operator"]) }),
    z.strictObject({ type: z.literal("enrolled_device"), id }),
  ]),
  lineage,
  relations: z.array(z.strictObject({ type: z.enum(["supports", "contradicts"]), evidenceId: id })).max(32),
  privacy: privacySchema,
  retention: retentionSchema,
  digest: digestSchema.optional(),
}

export const evidenceRecordSchema = z.strictObject({
  ...metadata,
  kind: z.enum([...candidateKind.options, "verified_fact"]),
  confidence: confidenceSchema,
  verification: verificationSchema,
  review: reviewSchema,
  integrity: z.discriminatedUnion("status", [
    z.strictObject({ status: z.literal("unchecked") }),
    z.strictObject({ status: z.enum(["verified", "mismatch", "unavailable"]), checkedAt: timestamp }),
  ]),
  history: z.array(historyEvent).min(1),
}).refine((record) => {
  const parents = record.lineage.type === "derived" ? record.lineage.parentIds : []
  const references = [...parents, ...record.relations.map((relation) => relation.evidenceId)]
  const events = record.history
  const integrityEvents = events.filter(({ event }) => event.startsWith("integrity_"))
  const latestIntegrity = integrityEvents.at(-1)
  const reviewEvents = events.filter(({ event }) => event.startsWith("review_"))
  const latestReview = reviewEvents.at(-1)
  const approvalIndex = latestReview ? events.lastIndexOf(latestReview) : -1
  return !references.includes(record.id) && new Set(parents).size === parents.length &&
    new Set(record.relations.map((r) => r.evidenceId)).size === record.relations.length &&
    time(record.collectedAt) <= time(record.createdAt) && time(record.createdAt) < time(record.retention.expiresAt) &&
    (record.collectionMethod === "derivation") === (record.lineage.type === "derived") &&
    !(record.origin.type === "enrolled_device" && record.collectionMethod !== "authorized_capture") &&
    !(record.collectionMethod === "authorized_capture" && record.origin.type !== "enrolled_device") &&
    events[0]?.event === "recorded" && events[0].at === record.createdAt &&
    events.every((e, i) => (i === 0 || e.event !== "recorded" && time(e.at) >= time(events[i - 1].at)) &&
      e.event.startsWith("review_") === (e.reviewId !== undefined)) &&
    (record.integrity.status === "unchecked" ? !latestIntegrity :
      latestIntegrity?.event === `integrity_${record.integrity.status}` && latestIntegrity.at === record.integrity.checkedAt) &&
    (!(record.integrity.status === "verified" || record.integrity.status === "mismatch") || !!record.digest) &&
    (record.review !== "approved" || (record.integrity.status === "verified" &&
      latestReview?.event === "review_approved" &&
      events.slice(0, approvalIndex).findLast((e) => e.event.startsWith("integrity_"))?.event === "integrity_verified" &&
      !events.slice(approvalIndex + 1).some((e) => e.event === "integrity_mismatch" || e.event === "integrity_unavailable"))) &&
    (record.review !== "rejected" || latestReview?.event === "review_rejected") &&
    (record.verification === "verified") === (record.kind === "verified_fact") &&
    (record.verification !== "verified" || (record.review === "approved" && record.lineage.type === "original" &&
      !!latestReview?.corroborationId && record.relations.some((r) => r.type === "supports" && r.evidenceId === latestReview.corroborationId))) &&
    (record.verification !== "refuted" || record.review === "rejected")
}, "Inconsistent evidence provenance or review state")

export type EvidenceRecord = z.infer<typeof evidenceRecordSchema>
export type ContentDigest = z.infer<typeof digestSchema>
const inputSchema = z.strictObject({ ...metadata, kind: candidateKind })

export function hashContent(bytes: Uint8Array): ContentDigest {
  return { algorithm: "sha256", hex: createHash("sha256").update(bytes).digest("hex") }
}

export function createEvidence(input: unknown): EvidenceRecord | undefined {
  const meta = inputSchema.safeParse(input)
  if (!meta.success) return undefined
  const result = evidenceRecordSchema.safeParse({
    ...meta.data, confidence: { level: "unassessed" }, verification: "unverified", review: "unreviewed",
    integrity: { status: "unchecked" }, history: [{ event: "recorded", at: meta.data.createdAt }],
  })
  return result.success ? result.data : undefined
}

/** Verify the content commitment, never the truthfulness of the source. Does not write. */
export function checkIntegrity(input: EvidenceRecord, bytes: Uint8Array | null, checkedAt: string): EvidenceRecord | undefined {
  const record = evidenceRecordSchema.safeParse(input)
  if (!record.success || !timestamp.safeParse(checkedAt).success ||
      time(checkedAt) < time(record.data.history.at(-1)!.at)) return undefined
  const previous = record.data
  const status = !bytes || !previous.digest ? "unavailable" :
    timingSafeEqual(Buffer.from(previous.digest.hex, "hex"), Buffer.from(hashContent(bytes).hex, "hex"))
      ? "verified" : "mismatch"
  // A recheck can leave an existing approval intact only if bytes still match.
  const invalidate = status !== "verified"
  const event = { event: `integrity_${status}` as const, at: checkedAt }
  const next = evidenceRecordSchema.safeParse({
    ...previous,
    kind: invalidate && previous.kind === "verified_fact" ? "unverified_claim" : previous.kind,
    review: invalidate && previous.review === "approved" ? "unreviewed" : previous.review,
    verification: invalidate && previous.verification === "verified" ? "unverified" : previous.verification,
    integrity: { status, checkedAt },
    history: [...previous.history, event],
  })
  return next.success ? next.data : undefined
}

export function isUsableEvidence(record: EvidenceRecord, at: string): boolean {
  return record.integrity.status === "verified" && record.review === "approved" &&
    record.verification !== "refuted" && record.kind !== "unknown" &&
    time(record.history.at(-1)!.at) <= time(at) && time(at) < time(record.retention.expiresAt) &&
    (record.privacy === "public" || record.privacy === "internal")
}

const reviewInput = z.discriminatedUnion("decision", [
  z.strictObject({ decision: z.enum(["approve", "reject", "refute"]), reviewId: id, at: timestamp, confidence: confidenceSchema }),
  z.strictObject({ decision: z.literal("verify_fact"), reviewId: id, at: timestamp, confidence: confidenceSchema, corroborationId: id }),
])

/** Proposed review output only. A future Heart-authorized writer must verify the inputs. */
export function planEvidenceReview(input: unknown, review: unknown, corroboration?: unknown): EvidenceRecord | undefined {
  const evidence = evidenceRecordSchema.safeParse(input)
  const command = reviewInput.safeParse(review)
  if (!evidence.success || !command.success) return undefined
  const current = evidence.data
  const op = command.data
  const approving = op.decision === "approve" || op.decision === "verify_fact"
  if (time(op.at) < time(current.history.at(-1)!.at) ||
      current.history.some((e) => e.reviewId === op.reviewId) ||
      (approving && (current.review !== "unreviewed" || current.integrity.status !== "verified" ||
        current.kind === "unknown" || time(op.at) >= time(current.retention.expiresAt) ||
        (current.privacy !== "public" && current.privacy !== "internal")))) return undefined
  if (op.decision === "verify_fact") {
    const support = evidenceRecordSchema.safeParse(corroboration)
    if (current.lineage.type !== "original" || (current.kind !== "unverified_claim" && current.kind !== "observation") ||
        !support.success || support.data.id !== op.corroborationId ||
        support.data.source.id === current.source.id || support.data.lineage.type !== "original" ||
        support.data.kind !== "observation" ||
        !current.relations.some((r) => r.type === "supports" && r.evidenceId === op.corroborationId) ||
        !isUsableEvidence(support.data, op.at)) return undefined
  }
  const result = evidenceRecordSchema.safeParse({
    ...current,
    kind: op.decision === "verify_fact" ? "verified_fact" : current.kind === "verified_fact" ? "unverified_claim" : current.kind,
    confidence: op.confidence,
    review: approving ? "approved" : "rejected",
    verification: op.decision === "verify_fact" ? "verified" : op.decision === "refute" ? "refuted" : "unverified",
    history: [...current.history, {
      event: approving ? "review_approved" : "review_rejected", at: op.at, reviewId: op.reviewId,
      ...(op.decision === "verify_fact" ? { corroborationId: op.corroborationId } : {}),
    }],
  })
  return result.success ? result.data : undefined
}
