import { z } from "zod"
import { createSherlockReport } from "./sherlock.ts"

export const assessmentTools = ["Nmap", "OWASP ZAP", "Nuclei", "WhatWeb", "testssl.sh"] as const
const severity = z.enum(["informational", "low", "moderate", "high", "critical"])
const shortText = (max: number) => z.string().trim().min(1).max(max).regex(/^[^\p{Cc}\p{Cf}]+$/u)

const evidence = z.strictObject({
  assessmentId: z.uuid(),
  authorizationRef: z.uuid(),
  authorizedToReview: z.literal(true),
  archive: z.boolean().optional(),
  tool: z.enum(assessmentTools),
  observations: z.array(z.strictObject({
    title: shortText(160),
    evidenceRef: z.uuid(),
    observedAt: z.iso.datetime(),
    reportedSeverity: severity,
    remediation: shortText(500).optional(),
  })).min(1).max(100),
}).refine(({ observations }) => new Set(observations.map((item) => item.evidenceRef)).size === observations.length)

export function createAssessmentReport(payload: unknown, now = new Date()) {
  if (typeof payload === "object" && payload !== null && "tool" in payload && payload.tool === "Sherlock") {
    return createSherlockReport(payload, now)
  }
  const parsed = evidence.safeParse(payload)
  if (!parsed.success || parsed.data.observations.some((item) => Date.parse(item.observedAt) > now.getTime())) return undefined
  const { assessmentId, authorizationRef, tool, observations } = parsed.data
  return {
    format: "fx1-assessment-review-v1" as const,
    verification: "imported_unverified" as const,
    assessmentId,
    authorizationRef,
    tool,
    generatedAt: now.toISOString(),
    observations,
  }
}
