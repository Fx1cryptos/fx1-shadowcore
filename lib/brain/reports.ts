import { z } from "zod"
import { id, timestamp } from "../mind/evidence.ts"
import type { ReasoningResult } from "./contracts.ts"
import { readAuditedBrainResult } from "./orchestrator.ts"
import { validatePublicResearchMetadata, type PublicResearchMetadata } from "./research.ts"

const reportInput = z.strictObject({
  reportId: id,
  period: z.strictObject({ start: timestamp, end: timestamp }),
  createdAt: timestamp,
}).refine((input) => Date.parse(input.period.start) < Date.parse(input.period.end) &&
  Date.parse(input.period.end) <= Date.parse(input.createdAt))

export interface IntelligenceReport {
  readonly reportId: string
  readonly period: { readonly start: string; readonly end: string }
  readonly createdAt: string
  readonly humanReview: "pending"
  readonly catalogReferences: readonly PublicResearchMetadata[]
  // Keep reviewed snapshots separate; a later run must not overwrite the history.
  readonly sections: readonly {
    readonly runId: string
    readonly reasoningAt: string
    readonly question: ReasoningResult["request"]
    readonly summary: ReasoningResult["summary"]
    readonly evidenceReviewed: ReasoningResult["evidence"]
    readonly importantFindings: ReasoningResult["findings"]
    readonly verifiedDevelopments: ReasoningResult["findings"]
    readonly observedPatterns: ReasoningResult["patterns"]
    readonly contradictions: ReasoningResult["contradictions"]
    readonly uncertainties: ReasoningResult["confidence"]["gaps"]
    readonly confidence: ReasoningResult["confidence"]
    readonly hypotheses: ReasoningResult["hypotheses"]
    readonly investigation?: ReasoningResult["investigation"]
    readonly riskAssessment?: ReasoningResult["riskAssessment"]
    readonly recommendations: ReasoningResult["recommendations"]
    readonly provider: ReasoningResult["provider"]
  }[]
}

/** Internal builder for already validated, audited Brain results only.
 * There is no public report boundary, scheduling, persistence or delivery.
 */
export function createIntelligenceReport(
  input: unknown, runs: readonly ReasoningResult[], references: readonly unknown[] = [],
): IntelligenceReport | undefined {
  const header = reportInput.safeParse(input)
  if (!header.success || runs.length > 32 || references.length > 32) return undefined
  const { start, end } = header.data.period
  const withinPeriod = (value: string) => Date.parse(value) >= Date.parse(start) && Date.parse(value) < Date.parse(end)
  const catalogReferences: PublicResearchMetadata[] = []
  for (const record of references) {
    const row = validatePublicResearchMetadata(record)
    if (!row || !withinPeriod(row.retrievedAt) || catalogReferences.some((item) => item.documentRef === row.documentRef)) return undefined
    catalogReferences.push(row)
  }
  const ordered: ReasoningResult[] = []
  for (const run of runs) {
    const snapshot = readAuditedBrainResult(run)
    if (!snapshot || !withinPeriod(snapshot.createdAt) || ordered.some((item) => item.id === snapshot.id)) return undefined
    ordered.push(snapshot)
  }
  ordered.sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt) || a.id.localeCompare(b.id))
  return structuredClone({
    ...header.data,
    humanReview: "pending",
    catalogReferences,
    sections: ordered.map((run) => ({
      runId: run.id,
      reasoningAt: run.createdAt,
      question: run.request,
      summary: run.summary,
      evidenceReviewed: run.evidence,
      importantFindings: run.findings,
      verifiedDevelopments: run.findings.filter((item) => item.kind === "verified_fact" && item.verification === "verified"),
      observedPatterns: run.patterns,
      contradictions: run.contradictions,
      uncertainties: run.confidence.gaps,
      confidence: run.confidence,
      hypotheses: run.hypotheses,
      investigation: run.investigation,
      riskAssessment: run.riskAssessment,
      recommendations: run.recommendations,
      provider: run.provider,
    })),
  })
}
