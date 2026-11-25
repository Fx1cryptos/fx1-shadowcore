import { z } from "zod"

export const inventoryTools = ["Nmap", "OWASP ZAP", "Nuclei", "WhatWeb", "testssl.sh", "Sherlock"] as const
export const offlineWorker = { enrollment: "Not enabled", execution: "Disabled" } as const

const digest = z.string().regex(/^[0-9a-f]{64}$/)
const platform = z.strictObject({
  os: z.enum(["linux", "android"]),
  architecture: z.enum(["x86_64", "arm64", "arm", "unknown"]),
  runtime: z.enum(["native", "container", "proot", "unknown"]),
})
const version = z.string().max(48).regex(/^v?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.]+)?$/)
const tool = z.discriminatedUnion("state", [
  z.strictObject({ name: z.enum(inventoryTools), state: z.literal("reported_present"), version }),
  z.strictObject({ name: z.enum(inventoryTools), state: z.enum(["missing", "not_checked", "unavailable"]) }),
])

const identity = { protocol: z.literal(1), workerId: z.uuid() }
const enrollment = z.strictObject({
  ...identity, platform, certificateSha256: digest,
})
const inventory = z.strictObject({
  ...identity, platform, observedAt: z.iso.datetime(), tools: z.array(tool).max(inventoryTools.length),
})
const receipt = z.strictObject({
  ...identity, authorizationRef: z.uuid(), scopeRef: z.uuid(), evidenceRef: z.uuid(),
  sha256: digest, observedAt: z.iso.datetime(),
})

// These bindings come from trusted server state in a future transport, never
// from the payload. The offline decoders do not authenticate or enroll anyone.
type WorkerBinding = { workerId: string; certificateSha256: string; active: boolean }
type EvidenceApproval = { workerId: string; authorizationRef: string; scopeRef: string; evidenceRef: string; sha256: string; active: boolean }

function isFresh(observedAt: string, receivedAt: Date) {
  const age = receivedAt.getTime() - Date.parse(observedAt)
  return Number.isFinite(age) && age >= -30_000 && age <= 120_000
}

function supported(p: z.infer<typeof platform>) {
  return p.os === "linux" && p.architecture === "x86_64" && p.runtime === "native"
}

export function parseEnrollmentCandidate(input: unknown) {
  const parsed = enrollment.safeParse(input)
  if (!parsed.success) return undefined
  return { candidate: parsed.data, compatibility: supported(parsed.data.platform) ? "candidate" : "unsupported", ...offlineWorker }
}

export function parseInventory(input: unknown, binding: WorkerBinding, peerSha256: string, receivedAt: Date) {
  const parsed = inventory.safeParse(input)
  if (!parsed.success || !binding.active || peerSha256 !== binding.certificateSha256 ||
      parsed.data.workerId !== binding.workerId || !isFresh(parsed.data.observedAt, receivedAt)) return undefined
  const { workerId, observedAt, tools, platform } = parsed.data
  if (new Set(tools.map(item => item.name)).size !== tools.length) return undefined
  return {
    workerId, observedAt, tools,
    compatibility: supported(platform) ? "candidate" as const : "unsupported" as const,
    verification: "reported_unverified" as const,
    ...offlineWorker,
  }
}

export function reviewEvidenceReceipt(
  input: unknown, binding: WorkerBinding, peerSha256: string, approval: EvidenceApproval, receivedAt: Date,
) {
  const parsed = receipt.safeParse(input)
  if (!parsed.success || !binding.active || !approval.active || peerSha256 !== binding.certificateSha256 ||
      !isFresh(parsed.data.observedAt, receivedAt)) return undefined
  const { workerId, authorizationRef, scopeRef, evidenceRef, sha256, observedAt } = parsed.data
  if (workerId !== binding.workerId || workerId !== approval.workerId || authorizationRef !== approval.authorizationRef || scopeRef !== approval.scopeRef ||
      evidenceRef !== approval.evidenceRef || sha256 !== approval.sha256) return undefined
  return {
    evidence: { workerId, authorizationRef, scopeRef, evidenceRef, sha256, observedAt, verification: "imported_unverified" as const },
    audit: { action: "evidence_receipt_validated" as const, workerId, authorizationRef, scopeRef, evidenceRef, receivedAt: receivedAt.toISOString() },
  }
}
