import { Buffer } from "node:buffer"
import { z } from "zod"
import { hashContent, id, retentionSchema, timestamp, type ContentDigest } from "../mind/evidence.ts"
import { privacySchema } from "../mind/privacy.ts"

const digest = z.strictObject({ algorithm: z.literal("sha256"), hex: z.string().regex(/^[a-f0-9]{64}$/) })
const offset = z.number().int().nonnegative().max(24 * 60 * 60 * 1000)
const source = z.strictObject({
  evidenceId: id, artifactRef: id, authorizationRef: id, sourceId: id, collectedAt: timestamp,
  durationMs: offset, digest, privacy: privacySchema.default("unknown"), retention: retentionSchema,
})
const sampling = z.strictObject({
  startMs: offset, intervalMs: z.number().int().min(1000).max(60 * 60 * 1000),
  maxFrames: z.number().int().min(1).max(120),
})
const frame = z.strictObject({
  evidenceId: id, sourceEvidenceId: id, offsetMs: offset, digest,
})
const manifestSchema = z.strictObject({
  source, sampling, processedAt: timestamp, frames: z.array(frame).min(1).max(120),
}).refine((manifest) => {
  const { source, sampling, processedAt, frames } = manifest
  return Date.parse(source.collectedAt) <= Date.parse(processedAt) &&
    Date.parse(processedAt) < Date.parse(source.retention.expiresAt) &&
    frames.length <= sampling.maxFrames && new Set(frames.map((entry) => entry.evidenceId)).size === frames.length &&
    frames.every((entry, index) => entry.sourceEvidenceId === source.evidenceId && entry.evidenceId !== source.evidenceId &&
      entry.offsetMs === sampling.startMs + index * sampling.intervalMs && entry.offsetMs < source.durationMs)
})

export type VideoManifestInput = z.input<typeof manifestSchema>
export type FrameManifest = Readonly<{
  readonly status: "metadata_only"
  readonly integrity: "bytes_unchecked"
  readonly entry: z.infer<typeof manifestSchema>
  readonly commitment: ContentDigest
}>

/** Validate declared sample order and commit metadata; never extracts or attests frames. */
export function createFrameManifest(input: unknown): FrameManifest | undefined {
  const parsed = manifestSchema.safeParse(input)
  if (!parsed.success) return undefined
  return {
    status: "metadata_only", integrity: "bytes_unchecked", entry: parsed.data,
    commitment: hashContent(Buffer.from(JSON.stringify(parsed.data), "utf8")),
  }
}

/** A previously trusted manifest commitment is required. Frame bytes remain unchecked. */
export function verifyFrameManifest(entry: unknown, expected: ContentDigest): boolean {
  const record = createFrameManifest(entry)
  return record !== undefined && expected.algorithm === "sha256" && record.commitment.hex === expected.hex
}
