import { randomUUID } from "node:crypto"
import { isDeepStrictEqual } from "node:util"
import { radioOperationSchema, type RadioOperation } from "../heart/contracts.ts"
import { createHeartGuard, takeRadioAdmission, type HeartDependencies } from "../heart/policy.ts"
import { reserveRadioWork, type RadioLeaseStore } from "../heart/radio-lease.ts"
import { createEvidence, checkIntegrity, hashContent, type EvidenceRecord } from "../mind/evidence.ts"
import { maxCaptureBytes, maxRecords, pcapVersion, validateCapture, summarizeFrameControls } from "./pcap.ts"

type Counts = NonNullable<ReturnType<typeof summarizeFrameControls>>
interface Capture {
  bytes: Buffer
  offsets: number[]
  evidence: EvidenceRecord
  target: string
  artifact: string
  expires: number
}
interface Report {
  id: string
  target: string
  findings: { parser: string; analysis: string; timestamp: string; counts: Counts; limitation: string }
  evidence: EvidenceRecord
  source: EvidenceRecord
}

// Private application service. One bounded working set, no persistent store, pathname or transport.
export function createOfflineWifi(heart: HeartDependencies, leases?: RadioLeaseStore) {
  const guard = createHeartGuard(heart)
  const now = heart.now ?? Date.now
  let capture: Capture | undefined
  let report: Report | undefined
  let timer: ReturnType<typeof setTimeout> | undefined
  let disposed = false
  const clear = () => {
    clearTimeout(timer)
    capture?.bytes.fill(0)
    capture = undefined
    report = undefined
  }
  const prune = () => { if (capture && !(now() < capture.expires)) clear() }

  // Server-selected action and one audited bounded reservation per call. Never dispatch a worker.
  async function permit(request: Request, op: RadioOperation, bytes: number, items: number) {
    if (disposed || request.signal.aborted) return
    const started = now()
    const decision = await guard(request, op)
    const admission = takeRadioAdmission(decision)
    if (!decision.allowed || !admission || !leases || bytes > op.limits.maxBytes || items > op.limits.maxItems) return
    try {
      const lease = await leases.issue(op.approvalId, structuredClone(admission.scope))
      if (!lease || lease.approvalId !== op.approvalId || !isDeepStrictEqual(lease.scope, admission.scope) ||
          !Number.isSafeInteger(lease.startsAt) || lease.startsAt > now() || !Number.isSafeInteger(lease.expiresAt) ||
          lease.expiresAt > admission.deadline || lease.expiresAt > lease.startsAt + op.limits.durationMs) return
      const deadline = Math.min(started + op.limits.durationMs, lease.expiresAt)
      const alive = () => !disposed && !request.signal.aborted && now() < deadline
      if (alive() && await reserveRadioWork(leases, lease, { sequence: 1, bytes, items }) && alive()) return alive
    } catch { /* No private adapter errors escape. */ }
  }

  return {
    async importCapture(request: Request, raw: unknown, input: Uint8Array) {
      prune()
      const op = radioOperationSchema.safeParse(raw).data
      if (op?.action !== "wifi.offline_import" || !(input instanceof Uint8Array) ||
          input.buffer instanceof SharedArrayBuffer || input.byteLength > maxCaptureBytes) return
      const size = input.byteLength
      const budget = Math.min(maxRecords, op.limits.maxItems)
      const alive = await permit(request, op, size, budget)
      if (!alive || size !== input.byteLength || !alive()) return
      const bytes = Buffer.from(input)
      if (hashContent(bytes).hex !== op.sha256) return
      const offsets = validateCapture(bytes, budget, alive)
      if (!offsets) return
      const at = new Date(now()).toISOString()
      // Collection time here denotes receipt of the supplied artifact, not time on the air.
      const expires = now() + 300_000
      const original = createEvidence({ id: randomUUID(), category: "assessment", contentType: "application/octet-stream",
        source: { type: "assessment_import", id: op.targetRef }, collectedAt: at, createdAt: at, collectionMethod: "import",
        origin: { type: "subsystem", id: "assessment" }, lineage: { type: "original", artifactId: op.artifactId },
        relations: [], privacy: "restricted", retention: { classification: "short_lived", expiresAt: new Date(expires).toISOString() },
        digest: hashContent(bytes), kind: "observation" })
      const evidence = original && checkIntegrity(original, bytes, at)
      if (evidence?.integrity.status !== "verified" || !alive()) return
      clear()
      capture = { bytes, offsets, evidence, target: op.targetRef, artifact: op.artifactId, expires }
      timer = setTimeout(clear, Math.max(0, expires - now())).unref()
      return { evidenceId: evidence.id, parser: pcapVersion, importedAt: at }
    },
    async analyze(request: Request, raw: unknown) {
      prune()
      const op = radioOperationSchema.safeParse(raw).data
      const src = capture
      if (op?.action !== "wifi.analysis") return
      const alive = await permit(request, op, op.limits.maxBytes, op.limits.maxItems)
      if (!alive || !src || src.target !== op.targetRef || src.artifact !== op.artifactId ||
          src.evidence.digest?.hex !== op.sha256 || src.bytes.length > op.limits.maxBytes ||
          src.offsets.length > op.limits.maxItems || capture !== src || now() >= src.expires || hashContent(src.bytes).hex !== op.sha256) return
      const counts = summarizeFrameControls(src.bytes, src.offsets, alive)
      if (!counts) return
      const at = new Date(now()).toISOString()
      const findings = { parser: pcapVersion, analysis: "frame-types/1", timestamp: at, counts,
        limitation: "Frame-control fields only; network identity, security configuration and absence of activity are unverified." }
      const bytes = Buffer.from(JSON.stringify(findings))
      const id = randomUUID()
      const derived = createEvidence({ id, category: "assessment", contentType: "application/json", source: src.evidence.source,
        collectedAt: at, createdAt: at, collectionMethod: "derivation", origin: src.evidence.origin,
        lineage: { type: "derived", parentIds: [src.evidence.id] }, relations: [], privacy: "restricted",
        retention: src.evidence.retention, digest: hashContent(bytes), kind: "observation" })
      const evidence = derived && checkIntegrity(derived, bytes, at)
      if (evidence?.integrity.status !== "verified" || !alive() || now() >= src.expires) return
      report = { id, target: src.target, findings, evidence, source: src.evidence }
      return { reportId: id }
    },
    async readReport(request: Request, raw: unknown) {
      prune()
      const op = radioOperationSchema.safeParse(raw).data
      const row = report
      if (op?.action !== "wifi.report_access") return
      const alive = await permit(request, op, op.limits.maxBytes, 1)
      if (!alive || !row || op.targetRef !== row.target || op.reportId !== row.id ||
          Buffer.byteLength(JSON.stringify(row)) > op.limits.maxBytes) return
      prune()
      return alive && alive() && report === row ? structuredClone(row) : undefined
    },
    dispose() { disposed = true; clear() },
  }
}
