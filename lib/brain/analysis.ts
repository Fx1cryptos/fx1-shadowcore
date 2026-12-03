import type {
  Confidence, Conflict, EvidenceReference, Gap, ModeSummary, Pattern, ReasoningRequest, Recommendation, ReasoningResult,
} from "./contracts.ts"

function conflictsFor(evidence: readonly EvidenceReference[]): Conflict[] {
  const present = new Set(evidence.map((row) => row.id))
  const seen = new Set<string>()
  const conflicts: Conflict[] = []
  for (const row of evidence) {
    for (const link of row.relations) {
      if (link.type !== "contradicts") continue
      const pair = [row.id, link.evidenceId].sort().join(":")
      if (seen.has(pair)) continue
      seen.add(pair)
      conflicts.push({
        reportedBy: row.id, counterpart: link.evidenceId,
        state: present.has(link.evidenceId) ? "unresolved" : "counterpart_not_retrieved",
      })
    }
  }
  return conflicts
}

function patternsFor(dimension: Pattern["dimension"], evidence: readonly EvidenceReference[]): Pattern[] {
  const groups = new Map<string, string[]>()
  for (const row of evidence) {
    const key = dimension === "source" ? `${row.source.type}:${row.source.id}` : row.category
    const group = groups.get(key)
    if (group) group.push(row.id)
    else groups.set(key, [row.id])
  }
  return [...groups.values()].filter((group) => group.length > 1)
    .map((evidenceIds) => ({ dimension, evidenceIds }))
}

const labels: Record<EvidenceReference["kind"], string> = {
  verified_fact: "Mind records this finding as verified.",
  observation: "Mind records an observation; it does not establish a verified fact.",
  unverified_claim: "The source claim is unverified.",
  inference: "The source records an inference, not an independently verified fact.",
  recommendation: "The source records a recommendation; no action is implied.",
  unknown: "The source does not establish this information.",
}

function summarize(request: ReasoningRequest, evidence: readonly EvidenceReference[], patterns: readonly Pattern[],
  conflicts: readonly Conflict[]): ModeSummary {
  switch (request.mode) {
    case "evidence_analysis": return { mode: request.mode, reviewed: evidence.length }
    case "technical_research": return { mode: request.mode, topic: request.topic, publicResearch: "not_retrieved" }
    case "security_analysis": return { mode: request.mode, scope: "defensive_review", scanPerformed: false }
    case "pattern_detection": return { mode: request.mode, groupBy: request.groupBy, groups: patterns.length }
    case "contradiction_analysis": return { mode: request.mode, unresolved: conflicts.length }
    case "root_cause": return { mode: request.mode, cause: "undetermined" }
    case "risk_assessment": return { mode: request.mode, severity: "unassessed" }
    case "recommendations": return { mode: request.mode, goal: request.goal }
    case "intelligence_summary": return { mode: request.mode, reviewed: evidence.length,
      verified: evidence.filter((row) => row.verification === "verified").length }
  }
}

export function analyzeMetadata(
  request: ReasoningRequest, evidence: readonly EvidenceReference[], mindUnavailable: boolean,
): Pick<ReasoningResult, "summary" | "findings" | "hypotheses" | "patterns" | "contradictions" | "recommendations" | "confidence" | "investigation" | "riskAssessment"> {
  const contradictions = conflictsFor(evidence)
  const newest = evidence.reduce<string | null>((value, row) =>
    value === null || Date.parse(row.collectedAt) > Date.parse(value) ? row.collectedAt : value, null)
  const reviewedCorroboration = evidence.flatMap((row) =>
    row.corroborationId ? [{ evidenceId: row.id, supportId: row.corroborationId }] : [])
  const gaps: Gap[] = ["source_reliability_not_assessed"]
  if (!evidence.length) gaps.push("no_eligible_evidence")
  if (mindUnavailable) gaps.push("mind_unavailable")
  if (contradictions.some((item) => item.state === "counterpart_not_retrieved")) gaps.push("missing_conflict_counterpart")
  if (request.mode === "root_cause") gaps.push("root_cause_not_established")
  if (request.mode === "risk_assessment" || request.mode === "security_analysis") gaps.push("risk_not_estimated")
  if (request.mode === "technical_research") gaps.push("no_public_research_retrieved")
  const confidence: Confidence = {
    evidenceStrength: evidence.some((item) => item.verification === "verified") ? "includes_verified" :
      evidence.length ? "unverified_only" : "none",
    sourceReliability: "not_assessed",
    recency: { newestObservation: newest, freshness: "not_assessed" },
    reviewedCorroboration,
    contradictions: contradictions.length,
    gaps,
    limitations: ["metadata_only", "no_live_research_or_scan", "no_semantic_inference"],
  }

  const ids = evidence.map((row) => row.id)
  const recommendations: Recommendation[] = []
  if (!ids.length) {
    recommendations.push({ code: "collect_evidence", evidenceIds: [], humanReviewRequired: true })
  } else {
    recommendations.push({ code: "verify_sources", evidenceIds: ids, humanReviewRequired: true })
    if (contradictions.length) {
      recommendations.unshift({ code: "resolve_conflicts", humanReviewRequired: true,
        evidenceIds: [...new Set(contradictions.flatMap((item) =>
          item.state === "unresolved" ? [item.reportedBy, item.counterpart] : [item.reportedBy]))] })
    }
    if (request.mode === "security_analysis" || request.mode === "risk_assessment" ||
        (request.mode === "recommendations" && request.goal === "review_controls")) {
      recommendations.push({ code: "review_controls", evidenceIds: ids, humanReviewRequired: true })
    }
  }
  if (request.mode === "recommendations" && request.goal !== "resolve_conflicts") {
    const preferred = request.goal === "verify_evidence" ? "verify_sources" : "review_controls"
    const index = recommendations.findIndex((entry) => entry.code === preferred)
    if (index > 0) recommendations.unshift(recommendations.splice(index, 1)[0])
  }
  const patterns = patternsFor(request.mode === "pattern_detection" ? request.groupBy : "source", evidence)
  return {
    summary: summarize(request, evidence, patterns, contradictions),
    findings: evidence.map((item) => ({
      kind: item.kind, verification: item.verification, evidenceId: item.id, explanation: labels[item.kind],
    })),
    hypotheses: [],
    patterns,
    contradictions,
    recommendations,
    confidence,
    ...(request.mode === "root_cause" ? { investigation: { cause: "undetermined", evidenceIds: ids } } : {}),
    ...(request.mode === "risk_assessment" || request.mode === "security_analysis"
      ? { riskAssessment: { severity: "unassessed", evidenceIds: ids } } : {}),
  }
}
