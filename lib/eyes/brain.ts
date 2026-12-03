import { Buffer } from "node:buffer"
import { checkIntegrity, createEvidence, hashContent, type EvidenceRecord } from "../mind/evidence.ts"
import { createMindReader, type ApprovedMemorySource } from "../mind/repository.ts"
import { readVisualSnapshot, type VisualAnalysis, type VisualObservation } from "./analysis.ts"

/** Future Brain consumers use this advisory projection after separate Heart authorization. */
export interface ApprovedVisualContext {
  readonly originalEvidenceId: string
  readonly analysisEvidenceId: string
  readonly observations: readonly VisualObservation[]
  readonly limitations: VisualAnalysis["limitations"]
  readonly absenceInference: "not_permitted"
}

/** Pure unreviewed proposal for the analyzed metadata, not an intake or review. */
export function createVisualCandidate(result: VisualAnalysis, evidenceId: string, createdAt: string): EvidenceRecord | undefined {
  const snapshot = readVisualSnapshot(result)
  if (!snapshot || snapshot.image.source.kind === "synthetic" || !snapshot.analysis.observations.length ||
      snapshot.analysis.observations.some((row) => row.method !== "png_container")) return undefined
  const { analysis, image: { provenance } } = snapshot
  const bytes = Buffer.from(JSON.stringify(analysis), "utf8")
  const record = createEvidence({
    id: evidenceId, category: "visual", contentType: "application/json",
    source: provenance.source, collectedAt: analysis.processedAt, createdAt, collectionMethod: "derivation",
    origin: { type: "subsystem", id: "application" },
    lineage: { type: "derived", parentIds: [provenance.id] }, relations: [],
    privacy: provenance.privacy, retention: provenance.retention, kind: "observation", digest: hashContent(bytes),
  })
  return record && checkIntegrity(record, bytes, createdAt)
}

function sameIdentity(current: EvidenceRecord, expected: EvidenceRecord): boolean {
  return current.id === expected.id && current.digest?.hex === expected.digest?.hex &&
    current.digest?.algorithm === expected.digest?.algorithm && current.source.id === expected.source.id &&
    current.source.type === expected.source.type && current.category === expected.category &&
    current.contentType === expected.contentType && current.collectionMethod === expected.collectionMethod &&
    current.origin.type === expected.origin.type && current.origin.id === expected.origin.id &&
    current.collectedAt === expected.collectedAt && current.createdAt === expected.createdAt &&
    current.privacy === expected.privacy &&
    current.retention.classification === expected.retention.classification &&
    current.retention.expiresAt === expected.retention.expiresAt &&
    JSON.stringify(current.lineage) === JSON.stringify(expected.lineage)
}

/** Internal only. Reads both the source and exact approved candidate in one Mind snapshot. */
export async function readApprovedVisualContext(
  result: VisualAnalysis, candidate: { readonly id: string; readonly createdAt: string },
  mind: ApprovedMemorySource, clock: () => number = Date.now,
): Promise<{ readonly status: "approved"; readonly context: ApprovedVisualContext } |
  { readonly status: "not_available" | "unavailable" }> {
  const snapshot = readVisualSnapshot(result)
  const expected = createVisualCandidate(result, candidate.id, candidate.createdAt)
  if (!snapshot || !expected || expected.privacy !== "internal") return { status: "not_available" }
  const read = await createMindReader(mind, clock)({ evidenceId: expected.id, limit: 8, privacy: "internal", review: "approved" })
  if (read.status !== "ok") return { status: "unavailable" }
  const match = read.hits.some(({ evidence }) =>
    evidence.some((row) => row.kind === "observation" && row.verification === "unverified" && sameIdentity(row, expected)) &&
    evidence.some((row) => sameIdentity(row, snapshot.image.provenance)))
  return match ? { status: "approved", context: {
    originalEvidenceId: snapshot.image.provenance.id, analysisEvidenceId: expected.id,
    observations: snapshot.analysis.observations, limitations: snapshot.analysis.limitations, absenceInference: "not_permitted",
  } } : { status: "not_available" }
}
