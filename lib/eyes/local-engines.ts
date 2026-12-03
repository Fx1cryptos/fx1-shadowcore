import { z } from "zod"
import { readValidatedImage, type ImageEvidence } from "./evidence.ts"
import { redactText } from "../mind/privacy.ts"
import { imageLimits } from "./png.ts"

const tasks = { onnx_object_detection: "objects", tesseract_ocr: "ocr", local_vlm: "scene",
  sam2_mask: "segmentation", relative_depth: "depth" } as const
type Engine = keyof typeof tasks
export function localEngineStatus(engine: Engine) {
  if (!Object.hasOwn(tasks, engine)) return undefined
  return { engine, task: tasks[engine], availability: "needs_configuration", modelVersion: null,
    runtimeVersion: null, languageDataVersion: null, input: "image/png", dispatch: "disabled",
    limits: { ...imageLimits, maxText: 512, maxObservations: 32, timeoutMs: 3000 },
    cancellation: "abort_before_dispatch" } as const
}

// Readiness only: issued evidence is not an authorization to process pixels.
export function localReadiness(engine: Engine, image: ImageEvidence, signal: AbortSignal, now = Date.now()) {
  if (signal.aborted) return "cancelled"
  const issued = readValidatedImage(image)
  if (!issued || !localEngineStatus(engine) || issued.source.kind === "synthetic" ||
      issued.provenance.privacy !== "internal" || issued.provenance.integrity.status !== "verified" ||
      !(now >= Date.parse(issued.provenance.createdAt) && now < Date.parse(issued.provenance.retention.expiresAt))) return "denied"
  return "needs_configuration"
}

// Output contracts validate data only. They cannot issue an Eyes snapshot or a Mind candidate.
const bounded = z.number().min(0).max(1)
const box = z.tuple([bounded, bounded, bounded, bounded]).refine(([x, y, w, h]) =>
  w > 0 && h > 0 && x + w <= 1 && y + h <= 1)
const derivative = z.strictObject({ evidenceId: z.uuid(), parentId: z.uuid(), sourceSha256: z.hash("sha256"),
  outputSha256: z.hash("sha256"), parameterDigest: z.hash("sha256"), processedAt: z.iso.datetime() })
  .refine(x => x.evidenceId !== x.parentId)
export const localOutputSchemas = {
  onnx_object_detection: z.array(z.strictObject({ classIndex: z.int().nonnegative(), confidence: bounded, box })).max(32),
  local_vlm: z.strictObject({ kind: z.literal("interpretation"), description: z.string().min(1).max(512),
    uncertainty: z.literal("unverified") }),
  sam2_mask: derivative,
  relative_depth: derivative,
  tesseract_ocr: z.strictObject({ language: z.literal("eng"), text: z.string().max(512) }),
} as const

export function filterOcrOutput(raw: unknown, privacy: unknown) {
  if (privacy !== "internal") return { status: "withheld" } as const
  const parsed = localOutputSchemas.tesseract_ocr.safeParse(raw)
  if (!parsed.success) return { status: "invalid_output" } as const
  if (!parsed.data.text.trim()) return { status: "no_text_returned" } as const
  const text = redactText(parsed.data.text, privacy)
  return text.status === "unchanged" ? { status: "untrusted_text", text: text.text, verification: "unverified",
    humanReview: "pending" } as const : { status: "withheld" } as const
}
