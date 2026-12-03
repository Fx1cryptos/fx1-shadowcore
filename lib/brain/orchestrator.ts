import { randomUUID } from "node:crypto"
import { z } from "zod"
import { operationSchema } from "../heart/contracts.ts"
import type { HeartAuthorizer } from "../heart/policy.ts"
import type { EvidenceRecord } from "../mind/evidence.ts"
import { externalTransferDecision } from "../mind/privacy.ts"
import { createMindReader, type ApprovedMemorySource, type RetrievalHit } from "../mind/repository.ts"
import { analyzeMetadata } from "./analysis.ts"
import { providerNames, requestSchema, type EvidenceReference, type ProviderAttempt,
  type ProviderName, type ReasoningRequest, type ReasoningResult } from "./contracts.ts"
import { providerCatalog, type SyntheticTransport } from "./providers.ts"

export type BrainReply =
  | { readonly status: "ok"; readonly result: ReasoningResult }
  | { readonly status: "invalid_request" | "unauthorized" | "unavailable" }

export type BrainAuditEvent = Readonly<
  { runId: string; at: string; kind: "reasoning_completed"; result: ReasoningResult } |
  { runId: string; at: string; kind: "reasoning_denied"; reason: "invalid_request" | "unauthorized" | "unavailable" }
>
export interface BrainAuditSink {
  /** A future live sink must be private and durable. Never accept request headers or raw payloads. */
  record(event: BrainAuditEvent): Promise<void>
}
interface Dependencies {
  readonly mind: ApprovedMemorySource
  readonly audit: BrainAuditSink
  readonly clock?: () => number
}

interface SyntheticOptions {
  readonly order?: readonly ProviderName[]
  readonly config?: Partial<Record<ProviderName, unknown>>
  readonly fixtures?: Partial<Record<ProviderName, SyntheticTransport>>
}

const orderSchema = z.array(z.enum(providerNames)).max(providerNames.length)
  .refine((list) => new Set(list).size === list.length)

function reference(row: EvidenceRecord): EvidenceReference {
  const review = row.history.findLast((event) => event.event === "review_approved")
  if (!review?.reviewId) throw new Error("Mind returned an incomplete review")
  const corroborationId = row.verification === "verified" ? review.corroborationId : undefined
  return {
    id: row.id, source: row.source, origin: row.origin, category: row.category, collectionMethod: row.collectionMethod,
    collectedAt: row.collectedAt, createdAt: row.createdAt, lineage: row.lineage, kind: row.kind,
    verification: row.verification, integrity: row.integrity, privacy: row.privacy, review: row.review,
    confidence: row.confidence, relations: row.relations, memoryRevisions: [], reviewDecisionId: review.reviewId,
    ...(corroborationId ? { corroborationId } : {}),
  }
}

function collect(hits: readonly RetrievalHit[], selection: ReasoningRequest["selection"]): EvidenceReference[] | undefined {
  const byId = new Map<string, { row: EvidenceRecord; contexts: { id: string; revision: number }[] }>()
  for (const hit of hits) {
    for (const row of hit.evidence) {
      const item = byId.get(row.id)
      if (item && JSON.stringify(item.row) !== JSON.stringify(row)) return undefined
      const context = { id: hit.memory.id, revision: hit.memory.revision }
      if (item) item.contexts.push(context)
      else byId.set(row.id, { row, contexts: [context] })
    }
  }
  const selected = new Set<string>()
  function include(id: string) {
    const item = byId.get(id)
    if (!item || selected.has(id)) return
    selected.add(id)
    if (item.row.lineage.type === "derived") item.row.lineage.parentIds.forEach(include)
    const support = item.row.verification === "verified"
      ? item.row.history.findLast((event) => event.event === "review_approved")?.corroborationId : undefined
    if (support) include(support)
  }
  for (const { row } of byId.values()) {
    const collected = Date.parse(row.collectedAt)
    if ((selection.evidenceId && row.id !== selection.evidenceId) ||
        (selection.category && row.category !== selection.category) ||
        (selection.source && (row.source.type !== selection.source.type || row.source.id !== selection.source.id)) ||
        (selection.collectedFrom && collected < Date.parse(selection.collectedFrom)) ||
        (selection.collectedBefore && collected >= Date.parse(selection.collectedBefore))) continue
    include(row.id)
  }
  return [...byId.values()].filter(({ row }) => selected.has(row.id)).sort((a, b) => a.row.id.localeCompare(b.row.id)).map(({ row, contexts }) => ({
    ...reference(row), memoryRevisions: contexts.sort((a, b) => a.id.localeCompare(b.id)),
  }))
}

// Bind reports to the exact in-process result recorded by the audit sink.
const auditedResults = new WeakMap<ReasoningResult, ReasoningResult>()

export function readAuditedBrainResult(result: ReasoningResult): ReasoningResult | undefined {
  const snapshot = auditedResults.get(result)
  return snapshot && structuredClone(snapshot)
}

function createRunner(deps: Dependencies, synthetic?: SyntheticOptions) {
  const now = deps.clock ?? Date.now
  const readMind = createMindReader(deps.mind, now)
  const order = orderSchema.parse(synthetic?.order ?? [])
  const providers = synthetic ? providerCatalog(synthetic.config, synthetic.fixtures) : undefined

  async function deny(runId: string, reason: "invalid_request" | "unauthorized" | "unavailable"): Promise<BrainReply> {
    try {
      await deps.audit.record({ runId, at: new Date(now()).toISOString(), kind: "reasoning_denied", reason })
      return { status: reason }
    } catch {
      return { status: "unavailable" }
    }
  }

  async function execute(runId: string, input: ReasoningRequest): Promise<BrainReply> {
    try {
      // Synthetic runs use public-only snapshots. A future scoped local Heart
      // operation may negotiate internal use; this milestone cannot.
      const retrieved = await readMind({ ...input.selection, privacy: "public", review: "approved" })
      const rows = retrieved.status === "ok" ? collect(retrieved.hits, input.selection) : undefined
      const evidence = rows ?? []
      const analysis = analyzeMetadata(input, evidence, rows === undefined)
      const attempts: ProviderAttempt[] = []
      let used: ReasoningResult["provider"]["used"] = "offline"
      let recommendations = analysis.recommendations

      // Mind denies all external egress. The only optional execution path here
      // is the explicit in-process fixture protocol, which never receives real IDs.
      if (providers && retrieved.status === "ok" && rows !== undefined && externalTransferDecision().allowed === false) {
        const aliases = new Map(evidence.map(({ id }, index) => [`e${index + 1}`, id]))
        for (const name of order) {
          const { attempt, output } = await providers[name].simulate({
            protocol: "brain-synthetic-v1", mode: input.mode, evidenceAliases: [...aliases.keys()],
          })
          if (attempt.result !== "synthetic_success") {
            attempts.push(attempt)
            continue
          }
          const preference = output
          const picked = preference && recommendations.find((item) => item.code === preference.code)
          if (!preference || !picked || (picked.evidenceIds.length > 0) !== (preference.citations.length > 0) ||
              !preference.citations.every((alias) => {
                const id = aliases.get(alias)
                return id !== undefined && picked.evidenceIds.includes(id)
              })) {
            attempts.push({ ...attempt, result: "invalid_response" })
            continue
          }
          attempts.push(attempt)
          used = name
          recommendations = [picked, ...recommendations.filter((item) => item !== picked)]
          break
        }
      }
      const expired = (at: number) => retrieved.status === "ok" && retrieved.hits.some((hit) =>
        Date.parse(hit.memory.retention.expiresAt) <= at ||
        hit.evidence.some((row) => Date.parse(row.retention.expiresAt) <= at))
      const current = now()
      if (expired(current)) return deny(runId, "unavailable")
      const result: ReasoningResult = {
        ...analysis, recommendations, id: runId, createdAt: new Date(current).toISOString(),
        request: input, evidence, provider: { used, execution: used === "offline" ? "deterministic" : "synthetic", attempts },
      }
      await deps.audit.record({ runId, at: result.createdAt, kind: "reasoning_completed", result: structuredClone(result) })
      const deliveredAt = now()
      if (!Number.isFinite(deliveredAt) || deliveredAt < current || expired(deliveredAt)) return deny(runId, "unavailable")
      auditedResults.set(result, structuredClone(result))
      return { status: "ok", result }
    } catch {
      return deny(runId, "unavailable")
    }
  }

  return { deny, execute, providers }
}

/** Production-facing server composition. It never accepts a synthetic transport. */
export function createBrainOrchestrator(deps: Dependencies & { readonly authorize?: HeartAuthorizer }) {
  const runner = createRunner(deps)
  return async (request: Request, raw: unknown): Promise<BrainReply> => {
    const runId = randomUUID()
    const input = requestSchema.safeParse(raw)
    if (!input.success) return runner.deny(runId, "invalid_request")
    // Heart does not yet support brain.reason. A read/admin or legacy cookie
    // must never be substituted for the exact reasoning scope.
    const operation = operationSchema.safeParse({ action: "brain.reason", ...input.data })
    if (!operation.success || !deps.authorize) return runner.deny(runId, "unauthorized")
    try {
      if ((await deps.authorize(request, operation.data)).allowed !== true) return runner.deny(runId, "unauthorized")
    } catch {
      return runner.deny(runId, "unavailable")
    }
    return runner.execute(runId, input.data)
  }
}

/** Offline developer/test surface only. Never mount in a route or use with real data. */
export function createSyntheticBrain(deps: Dependencies, options: SyntheticOptions = {}) {
  const runner = createRunner(deps, options)
  return {
    health: () => providerNames.map((name) => runner.providers![name].health()),
    run: async (raw: unknown): Promise<BrainReply> => {
      const runId = randomUUID()
      const input = requestSchema.safeParse(raw)
      return input.success ? runner.execute(runId, input.data) : runner.deny(runId, "invalid_request")
    },
  }
}
