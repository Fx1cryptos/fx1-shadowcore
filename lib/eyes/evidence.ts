import { Buffer } from "node:buffer"
import { z } from "zod"
import { checkIntegrity, createEvidence, hashContent, id, retentionSchema, timestamp, type EvidenceRecord } from "../mind/evidence.ts"
import { externalTransferDecision } from "../mind/privacy.ts"
import { imageLimits, inspectImage, type ImageFailure, type ImageMetadata } from "./png.ts"

const source = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.enum(["upload", "screenshot", "document_render", "synthetic"]), sourceId: id, artifactId: id }),
  z.strictObject({ kind: z.literal("sanitized_derivative"), sourceId: id, parentEvidenceId: id }),
])
const imageInput = z.strictObject({
  evidenceId: id,
  source,
  collectedAt: timestamp,
  createdAt: timestamp,
  privacy: z.enum(["internal", "restricted", "unknown"]).default("unknown"),
  retention: retentionSchema,
}).refine((row) => row.source.kind !== "sanitized_derivative" || row.privacy !== "internal")

export type ImageRequest = z.input<typeof imageInput>
export interface ImageEvidence {
  readonly source: z.infer<typeof source>
  readonly metadata: ImageMetadata
  readonly provenance: EvidenceRecord
  readonly status: "validated"
  readonly humanReview: "pending"
}

const issued = new WeakMap<ImageEvidence, ImageEvidence>()
export function readValidatedImage(image: ImageEvidence): ImageEvidence | undefined {
  const snapshot = issued.get(image)
  return snapshot && structuredClone(snapshot)
}

// Only an offline library boundary. A future intake must gate bytes and labels in Heart before calling.
export function createImageEvidence(raw: unknown, bytes: Uint8Array):
  { readonly status: "validated"; readonly image: ImageEvidence } | { readonly status: ImageFailure | "invalid_provenance" } {
  const parsed = imageInput.safeParse(raw)
  if (!parsed.success) return { status: "invalid_provenance" }
  if (!(bytes instanceof Uint8Array)) return { status: "unsupported_media" }
  if (bytes.byteLength > imageLimits.bytes) return { status: "too_large" }
  // Check and hash the same private copy even if the input view shares memory.
  const snapshot = Buffer.from(bytes)
  const image = inspectImage(snapshot)
  if (image.status !== "validated") return image
  const input = parsed.data
  const origin = input.source
  const lineage = origin.kind === "sanitized_derivative"
    ? { type: "derived", parentIds: [origin.parentEvidenceId] }
    : { type: "original", artifactId: origin.artifactId }
  const record = createEvidence({
    id: input.evidenceId, category: "visual", contentType: image.metadata.mediaType, collectedAt: input.collectedAt,
    createdAt: input.createdAt, source: { type: "operator_submission", id: input.source.sourceId },
    origin: { type: "subsystem", id: "application" },
    collectionMethod: lineage.type === "derived" ? "derivation" : "operator_submission",
    lineage,
    relations: [], privacy: input.privacy, retention: input.retention, digest: hashContent(snapshot), kind: "observation",
  })
  const provenance = record && checkIntegrity(record, snapshot, input.createdAt)
  if (!provenance || provenance.integrity.status !== "verified") return { status: "invalid_provenance" }
  const result: ImageEvidence = {
    status: "validated", source: input.source, metadata: image.metadata, provenance, humanReview: "pending",
  }
  issued.set(result, structuredClone(result))
  return { status: "validated", image: result }
}

export const imageTransferDecision = externalTransferDecision
