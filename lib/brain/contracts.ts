import { z } from "zod"
import { categorySchema, id, sourceSchema, timestamp, type EvidenceRecord } from "../mind/evidence.ts"

const selection = z.strictObject({
  evidenceId: id.optional(), category: categorySchema.optional(), source: sourceSchema.optional(),
  collectedFrom: timestamp.optional(), collectedBefore: timestamp.optional(),
  limit: z.number().int().min(1).max(12),
}).refine((q) => !q.collectedFrom || !q.collectedBefore || Date.parse(q.collectedFrom) < Date.parse(q.collectedBefore))

export const requestSchema = z.discriminatedUnion("mode", [
  z.strictObject({ mode: z.literal("evidence_analysis"), selection }),
  z.strictObject({ mode: z.literal("technical_research"), selection, topic: z.enum(["infrastructure", "defensive_controls", "evidence_quality"]) }),
  z.strictObject({ mode: z.literal("security_analysis"), selection }),
  z.strictObject({ mode: z.literal("pattern_detection"), selection, groupBy: z.enum(["source", "category"]) }),
  z.strictObject({ mode: z.literal("contradiction_analysis"), selection }),
  z.strictObject({ mode: z.literal("root_cause"), selection }),
  z.strictObject({ mode: z.literal("risk_assessment"), selection }),
  z.strictObject({ mode: z.literal("recommendations"), selection, goal: z.enum(["verify_evidence", "resolve_conflicts", "review_controls"]) }),
  z.strictObject({ mode: z.literal("intelligence_summary"), selection }),
])
export type ReasoningRequest = z.infer<typeof requestSchema>
export type Mode = ReasoningRequest["mode"]

export const providerNames = ["gemini", "openai", "anthropic", "ollama"] as const
export type ProviderName = typeof providerNames[number]
export type ProviderStatus = Readonly<{
  provider: ProviderName
  state: "unconfigured" | "configured" | "unavailable" | "verified"
  connection: "not_verified" | "verified"
}>
export type ProviderAttempt = Readonly<{
  provider: ProviderName
  model?: string
  result: "unconfigured" | "unavailable" | "timeout" | "failed" | "invalid_response" | "synthetic_success"
  execution: "none" | "synthetic"
}>

export type EvidenceReference = Readonly<Pick<EvidenceRecord, "id" | "source" | "origin" |
  "collectedAt" | "createdAt" | "collectionMethod" | "category" | "lineage" |
  "kind" | "verification" | "integrity" | "privacy" | "review" | "confidence" | "relations"> & {
  corroborationId?: string
  reviewDecisionId: string
  memoryRevisions: readonly { readonly id: string; readonly revision: number }[]
}>

export type Conflict = Readonly<{
  reportedBy: string
  counterpart: string
  state: "unresolved" | "counterpart_not_retrieved"
}>
export type Pattern = Readonly<{
  dimension: "source" | "category"
  evidenceIds: readonly string[]
}>
export type RecommendationCode = "collect_evidence" | "verify_sources" | "resolve_conflicts" | "review_controls"
export type Recommendation = Readonly<{
  code: RecommendationCode
  evidenceIds: readonly string[]
  humanReviewRequired: true
}>
export type Gap = "no_eligible_evidence" | "mind_unavailable" | "source_reliability_not_assessed" |
  "missing_conflict_counterpart" | "root_cause_not_established" | "risk_not_estimated" | "no_public_research_retrieved"

export type Confidence = Readonly<{
  evidenceStrength: "none" | "unverified_only" | "includes_verified"
  sourceReliability: "not_assessed"
  recency: { readonly newestObservation: string | null; readonly freshness: "not_assessed" }
  reviewedCorroboration: readonly { readonly evidenceId: string; readonly supportId: string }[]
  contradictions: number
  gaps: readonly Gap[]
  limitations: readonly ("metadata_only" | "no_live_research_or_scan" | "no_semantic_inference")[]
}>

export type ModeSummary =
  | { readonly mode: "evidence_analysis"; readonly reviewed: number }
  | { readonly mode: "technical_research"; readonly topic: Extract<ReasoningRequest, { mode: "technical_research" }>["topic"]; readonly publicResearch: "not_retrieved" }
  | { readonly mode: "security_analysis"; readonly scope: "defensive_review"; readonly scanPerformed: false }
  | { readonly mode: "pattern_detection"; readonly groupBy: Pattern["dimension"]; readonly groups: number }
  | { readonly mode: "contradiction_analysis"; readonly unresolved: number }
  | { readonly mode: "root_cause"; readonly cause: "undetermined" }
  | { readonly mode: "risk_assessment"; readonly severity: "unassessed" }
  | { readonly mode: "recommendations"; readonly goal: Extract<ReasoningRequest, { mode: "recommendations" }>["goal"] }
  | { readonly mode: "intelligence_summary"; readonly reviewed: number; readonly verified: number }

export interface ReasoningResult {
  readonly id: string
  readonly createdAt: string
  readonly request: ReasoningRequest
  readonly summary: ModeSummary
  readonly evidence: readonly EvidenceReference[]
  readonly findings: readonly {
    readonly kind: EvidenceReference["kind"]
    readonly verification: EvidenceReference["verification"]
    readonly evidenceId: string
    readonly explanation: string
  }[]
  /** No hypothesis is generated from metadata alone. */
  readonly hypotheses: readonly { readonly state: "untested"; readonly evidenceIds: readonly string[] }[]
  readonly patterns: readonly Pattern[]
  readonly contradictions: readonly Conflict[]
  readonly recommendations: readonly Recommendation[]
  /** Given metadata alone, the engine does not assert causes or assign severity. */
  readonly investigation?: { readonly cause: "undetermined"; readonly evidenceIds: readonly string[] }
  readonly riskAssessment?: { readonly severity: "unassessed"; readonly evidenceIds: readonly string[] }
  readonly confidence: Confidence
  readonly provider: { readonly used: "offline" | ProviderName; readonly execution: "deterministic" | "synthetic"; readonly attempts: readonly ProviderAttempt[] }
}
