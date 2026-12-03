import { z } from "zod"
import { id, timestamp } from "../mind/evidence.ts"
import { redactText } from "../mind/privacy.ts"
import { readValidatedImage, type ImageEvidence } from "./evidence.ts"
import type { ImageMetadata } from "./png.ts"

const task = z.enum(["metadata", "ocr", "objects", "scene", "anomaly"])
const requestSchema = z.strictObject({
  evidenceId: id, tasks: z.array(task).min(1).max(5), processedAt: timestamp,
}).refine(({ tasks }) => new Set(tasks).size === tasks.length)
export type AnalysisRequest = z.infer<typeof requestSchema>
export type VisionTask = z.infer<typeof task>
type EngineTask = Exclude<VisionTask, "metadata">

const box = z.strictObject({
  left: z.number().min(0).lt(1), top: z.number().min(0).lt(1),
  width: z.number().gt(0).max(1), height: z.number().gt(0).max(1),
}).refine((b) => b.left + b.width <= 1 && b.top + b.height <= 1)
const finding = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("ocr"), text: z.string().trim().min(1).max(512) }),
  z.strictObject({ kind: z.literal("object_detection"),
    label: z.enum(["person", "document", "display", "vehicle", "unknown_object"]), bounds: box.optional() }),
  z.strictObject({ kind: z.literal("interpretation"), label: z.enum(["document_like", "screen_like", "unclear_scene"]) }),
  z.strictObject({ kind: z.literal("inference"), label: z.enum(["possible_artifact", "uncertain_pattern"]) }),
  z.strictObject({ kind: z.literal("unknown"), task: z.enum(["ocr", "objects", "scene", "anomaly"]) }),
])
const outputs = z.array(finding).max(32)
type EngineFinding = z.infer<typeof finding>
type FilteredFinding =
  | Exclude<EngineFinding, { kind: "ocr" }>
  | { readonly kind: "ocr"; readonly disclosure: "fixture_text"; readonly text: string }
  | { readonly kind: "ocr"; readonly disclosure: "withheld" }

interface ObservationBase {
  readonly evidenceId: string
  readonly processedAt: string
}
export type VisualObservation =
  | (ObservationBase & { readonly kind: "image_property"; readonly method: "png_container";
      readonly confidence: "validated_structure"; readonly properties: ImageMetadata })
  | (ObservationBase & FilteredFinding & { readonly method: "synthetic_fixture"; readonly confidence: "unassessed";
      readonly verification: "unverified"; readonly engine: { readonly model: "fixture"; readonly version: "1" } })

/** Contract for a future reviewed, isolated local engine. Not accepted by the current runner. */
export interface LocalVisionEngine {
  readonly model: string
  readonly version: string
  analyze(image: { readonly bytes: Uint8Array; readonly properties: ImageMetadata },
    tasks: readonly EngineTask[], signal: AbortSignal): Promise<unknown>
}

/** In-process tests receive a metadata fixture only: never the pixels, evidence IDs or text from an image. */
export type SyntheticVisionEngine = (fixture: {
  readonly protocol: "eyes-synthetic-v1"; readonly properties: ImageMetadata; readonly tasks: readonly EngineTask[]
}) => unknown

export interface VisualAnalysis {
  readonly evidenceId: string
  readonly processedAt: string
  readonly status: "metadata_only" | "needs_configuration" | "invalid_engine_result" | "synthetic"
  readonly humanReview: "pending"
  readonly observations: readonly VisualObservation[]
  readonly unavailableTasks: readonly EngineTask[]
  readonly limitations: readonly ("no_installed_vision_engine" | "image_bytes_not_interpreted" | "synthetic_not_evidence")[]
}

const issued = new WeakMap<VisualAnalysis, { analysis: VisualAnalysis; image: ImageEvidence }>()
export function readVisualSnapshot(result: VisualAnalysis) {
  const snapshot = issued.get(result)
  return snapshot && structuredClone(snapshot)
}

function outputTask(row: EngineFinding): EngineTask {
  switch (row.kind) {
    case "ocr": return "ocr"
    case "object_detection": return "objects"
    case "interpretation": return "scene"
    case "inference": return "anomaly"
    case "unknown": return row.task
  }
}

function filterFinding(row: EngineFinding, privacy: ImageEvidence["provenance"]["privacy"]): FilteredFinding {
  if (row.kind !== "ocr") return row
  const text = redactText(row.text, privacy)
  return text.status === "unchanged" ? { kind: "ocr", disclosure: "fixture_text", text: text.text } :
    { kind: "ocr", disclosure: "withheld" }
}

export function analyzeImage(raw: unknown, image: ImageEvidence, simulate?: SyntheticVisionEngine):
  { readonly status: "invalid_request" } | { readonly status: "ok"; readonly analysis: VisualAnalysis } {
  const request = requestSchema.safeParse(raw)
  const validated = readValidatedImage(image)
  if (!request.success || !validated || request.data.evidenceId !== validated.provenance.id ||
      Date.parse(request.data.processedAt) < Date.parse(validated.provenance.createdAt) ||
      Date.parse(request.data.processedAt) >= Date.parse(validated.provenance.retention.expiresAt)) {
    return { status: "invalid_request" }
  }
  const { evidenceId, processedAt } = request.data
  const base = { evidenceId, processedAt }
  const tasks = request.data.tasks.filter((entry): entry is EngineTask => entry !== "metadata")
  const observations: VisualObservation[] = request.data.tasks.includes("metadata") ? [{
    ...base, kind: "image_property", method: "png_container", confidence: "validated_structure", properties: validated.metadata,
  }] : []
  const completed = new Set<EngineTask>()
  let status: VisualAnalysis["status"] = tasks.length ? "needs_configuration" : "metadata_only"
  if (tasks.length && simulate && validated.source.kind === "synthetic" && validated.provenance.privacy === "internal") {
    try {
      const data = outputs.safeParse(simulate({
        protocol: "eyes-synthetic-v1", properties: structuredClone(validated.metadata), tasks: [...tasks],
      }))
      if (!data.success || data.data.some((row) => !tasks.includes(outputTask(row)))) {
        status = "invalid_engine_result"
      } else {
        status = "synthetic"
        for (const row of data.data) {
          completed.add(outputTask(row))
          observations.push({
            ...base, ...filterFinding(row, validated.provenance.privacy), method: "synthetic_fixture",
            confidence: "unassessed", verification: "unverified", engine: { model: "fixture", version: "1" },
          })
        }
      }
    } catch {
      status = "invalid_engine_result"
    }
  }
  const analysis: VisualAnalysis = {
    ...base, status, observations, humanReview: "pending",
    unavailableTasks: tasks.filter((entry) => !completed.has(entry)),
    limitations: ["no_installed_vision_engine", "image_bytes_not_interpreted",
      ...(status === "synthetic" ? ["synthetic_not_evidence" as const] : [])],
  }
  issued.set(analysis, structuredClone({ analysis, image: validated }))
  return { status: "ok", analysis }
}
