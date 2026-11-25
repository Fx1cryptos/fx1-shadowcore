import { z } from "zod"

const version = z.string().regex(/^\d{1,4}\.\d{1,4}\.\d{1,4}$/)
const safeText = (max: number) => z.string().trim().min(1).max(max).regex(/^[^\p{Cc}\p{Cf}]+$/u)

function normalizeSource(value: string) {
  if (!/^https:\/\//i.test(value) || /[\s\\?#]/.test(value)) return undefined
  try {
    const url = new URL(value)
    const host = url.hostname
    // Reject IP literals, local/single-label names, credentials, and
    // nonstandard ports. This is metadata validation, never a fetch.
    if (!/^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z][a-z\d-]{1,62}$/.test(host) ||
        /\.(?:localhost|local|internal|invalid|test|onion)$/.test(host) ||
        url.username || url.password || url.port) return undefined
    return url.href
  } catch {
    return undefined
  }
}

const submission = z.strictObject({
  assessmentId: z.uuid(),
  authorizationRef: z.uuid(),
  authorizedToReview: z.literal(true),
  archive: z.boolean().optional(),
  tool: z.literal("Sherlock"),
  toolVersion: version,
  username: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/),
  investigationPurpose: safeText(240),
  executedAt: z.iso.datetime(),
  provenance: z.literal("external_sherlock_report"),
  observations: z.array(z.strictObject({
    evidenceRef: z.uuid(),
    sourceUrl: z.string().max(512).transform(normalizeSource).pipe(z.string()),
    observedAt: z.iso.datetime(),
    status: z.enum(["found", "not_found", "unavailable", "inconclusive"]),
  })).min(1).max(100),
})

export function createSherlockReport(input: unknown, now: Date) {
  const parsed = submission.safeParse(input)
  if (!parsed.success) return undefined
  const { authorizedToReview: _authorized, archive: _archive, ...evidence } = parsed.data
  const started = Date.parse(evidence.executedAt)
  const end = now.getTime()
  if (started > end || evidence.observations.some(item => {
    const time = Date.parse(item.observedAt)
    return time < started || time > end
  })) return undefined
  if (new Set(evidence.observations.map(item => item.evidenceRef.toLowerCase())).size !== evidence.observations.length ||
      new Set(evidence.observations.map(item => item.sourceUrl.replace(/\/+$/, ""))).size !== evidence.observations.length) return undefined

  return {
    ...evidence,
    format: "fx1-sherlock-review-v1" as const,
    verification: "imported_unverified" as const,
    identityAssessment: "username_match_is_not_identity_proof" as const,
    generatedAt: now.toISOString(),
  }
}

type WorkerInventory = {
  os: string
  architecture: string
  dependenciesVerified: boolean
  executableVersion?: string
  checkedAt: string
}

// Only a future server-side trusted inventory may supply this input. The
// current dashboard has no worker connection and passes no inventory.
export function sherlockReadiness(verifiedInventory?: WorkerInventory) {
  const base = { installation: "Not verified", version: null as string | null, execution: "Disabled", checkedAt: verifiedInventory?.checkedAt ?? null }
  if (!verifiedInventory) return { ...base, compatibility: "No verified Linux x86_64 worker", health: "Never checked" }
  const { os, architecture, dependenciesVerified, executableVersion } = verifiedInventory
  if (os !== "linux" || architecture !== "x86_64") return { ...base, compatibility: "Unsupported worker", health: "Unsupported worker" }
  if (!dependenciesVerified) return { ...base, compatibility: "Linux x86_64", health: "Dependencies not verified" }
  if (!version.safeParse(executableVersion).success) return { ...base, compatibility: "Linux x86_64", health: "Executable or version unavailable" }
  return { ...base, installation: "Verified", version: executableVersion ?? null, compatibility: "Linux x86_64", health: "Inventory verified" }
}
