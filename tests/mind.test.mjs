import assert from "node:assert/strict"
import test from "node:test"
import { createHeartGuard } from "../lib/heart/policy.ts"
import { operationSchema } from "../lib/heart/contracts.ts"
import { createAssessmentReport } from "../lib/assessment/report.ts"
import { offlineReaAdapter } from "../lib/rea/adapter.ts"
import { checkIntegrity, createEvidence, evidenceRecordSchema, hashContent, planEvidenceReview } from "../lib/mind/evidence.ts"
import { checkMindReviewAuthority } from "../lib/mind/governance.ts"
import { createMemoryProposal, memorySchema, planMemoryTransition } from "../lib/mind/lifecycle.ts"
import { externalTransferDecision, redactText } from "../lib/mind/privacy.ts"
import { createMindReader } from "../lib/mind/repository.ts"

const uuid = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`
const at = (seconds) => new Date(Date.UTC(2026, 0, 1, 0, 0, seconds)).toISOString()
const bytes = new TextEncoder().encode("abc")
const otherBytes = new TextEncoder().encode("changed")
const retention = { classification: "standard", expiresAt: at(50) }
const confidence = { level: "high", assessmentId: uuid(8) }
const unassessed = { level: "unassessed" }
const draft = {
  id: uuid(1), category: "assessment", contentType: "text/plain", source: { type: "assessment_import", id: uuid(2) },
  collectedAt: at(0), createdAt: at(1), collectionMethod: "import", origin: { type: "subsystem", id: "assessment" },
  lineage: { type: "original", artifactId: uuid(3) }, relations: [], privacy: "internal", retention,
  kind: "observation", digest: hashContent(bytes),
}
const verify = (overrides = {}) => checkIntegrity(createEvidence({ ...draft, ...overrides }), bytes, at(2))
function approvedEvidence(overrides = {}) {
  return planEvidenceReview(verify(overrides), { decision: "approve", at: at(3), reviewId: uuid(20), confidence })
}
const plan = (record, action, seconds, serial, context, extra = {}) =>
  planMemoryTransition(record, { action, at: at(seconds), decisionId: uuid(serial), ...extra }, context)
const proposal = (evidence = [approvedEvidence()], n = 4, expiresAt = at(45)) =>
  createMemoryProposal({ id: uuid(n), evidenceIds: evidence.map(({ id }) => id), createdAt: at(3),
    retention: { ...retention, expiresAt } })

function active(evidence = [approvedEvidence()], n = 4, expiresAt = at(45)) {
  const initial = proposal(evidence, n, expiresAt)
  const pending = plan(initial, "submit", 4, 30).next
  const approved = plan(pending, "approve", 5, 31, { evidence }).next
  return plan(approved, "activate", 6, 32, { evidence }).next
}

const readerOf = (rows, seconds = 10) => createMindReader({ async findApproved() { return rows } }, () => Date.parse(at(seconds)))

test("creation retains supplied provenance without inventing confidence, verification, or review", () => {
  const record = createEvidence(draft)
  for (const name of ["id", "category", "contentType", "source", "collectedAt", "createdAt", "collectionMethod", "origin", "lineage", "retention"]) {
    assert.deepEqual(record[name], draft[name])
  }
  assert.deepEqual(record.history, [{ event: "recorded", at: at(1) }])
  assert.equal(record.review, "unreviewed")
  assert.equal(record.verification, "unverified")
  assert.deepEqual(record.confidence, unassessed)
  assert.deepEqual(record.integrity, { status: "unchecked" })
})

test("rejects absent or malformed provenance, cycles to self, and payload or policy fields", () => {
  for (const invalid of [
    { ...draft, source: undefined }, { ...draft, id: "not an ID" }, { ...draft, collectedAt: at(7) },
    { ...draft, retention: { ...retention, expiresAt: at(1) } },
    { ...draft, source: { ...draft.source, id: "https://example.invalid/raw" } },
    { ...draft, lineage: { type: "derived", parentIds: [draft.id] }, collectionMethod: "derivation" },
    { ...draft, origin: { type: "enrolled_device", id: uuid(9) } },
    { ...draft, privacy: undefined }, { ...draft, kind: "verified_fact" },
    { ...draft, confidence }, { ...draft, raw: "synthetic secret" }, { ...draft, grant: "SUPER_ADMIN" },
  ]) assert.equal(createEvidence(invalid), undefined)
})

test("SHA-256 checks known bytes, preserves the original digest and traces content tampering", () => {
  assert.equal(hashContent(bytes).hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
  const verified = verify()
  assert.equal(verified.integrity.status, "verified")
  assert.equal(verified.verification, "unverified")
  const changed = checkIntegrity(verified, otherBytes, at(5))
  assert.equal(changed.integrity.status, "mismatch")
  assert.deepEqual(changed.digest, draft.digest)
  assert.deepEqual(changed.history.at(-1), { event: "integrity_mismatch", at: at(5) })
  assert.equal(checkIntegrity(verified, null, at(5)).integrity.status, "unavailable")
  assert.equal(checkIntegrity(createEvidence({ ...draft, digest: undefined }), bytes, at(2)).integrity.status, "unavailable")
  assert.equal(checkIntegrity(verified, bytes, at(1)), undefined)
})

test("derived evidence keeps distinct bytes, parents and supporting or contradicting references", () => {
  const derived = createEvidence({
    ...draft, id: uuid(19), kind: "inference", collectionMethod: "derivation",
    lineage: { type: "derived", parentIds: [draft.id] }, digest: hashContent(otherBytes),
    origin: { type: "subsystem", id: "mind" },
    relations: [{ type: "supports", evidenceId: uuid(27) }, { type: "contradicts", evidenceId: uuid(28) }],
  })
  assert.equal(derived.kind, "inference")
  assert.deepEqual(derived.lineage.parentIds, [draft.id])
  assert.equal(derived.relations.length, 2)
  assert.notDeepEqual(derived.digest, draft.digest)
  assert.equal(checkIntegrity(derived, bytes, at(2)).integrity.status, "mismatch")
})

test("integrity and review do not turn inferences or recommendations into facts", () => {
  for (const kind of ["inference", "recommendation", "unverified_claim", "observation"]) {
    const reviewed = approvedEvidence({ kind })
    assert.equal(reviewed.kind, kind)
    assert.equal(reviewed.verification, "unverified")
    assert.deepEqual(reviewed.confidence, confidence)
  }
  assert.equal(approvedEvidence({ kind: "unknown" }), undefined)
  const unknown = createEvidence({ ...draft, kind: "unknown" })
  assert.equal(unknown.kind, "unknown")
  const forged = { ...verify(), kind: "verified_fact", verification: "verified" }
  assert.equal(evidenceRecordSchema.safeParse(forged).success, false)
  assert.equal(planEvidenceReview(createEvidence(draft),
    { decision: "approve", at: at(3), reviewId: uuid(41), confidence }), undefined)
})

test("explicit fact review needs independent current evidence; a later failed check invalidates review", () => {
  const support = approvedEvidence({ id: uuid(10), source: { ...draft.source, id: uuid(11) } })
  const input = { relations: [{ type: "supports", evidenceId: support.id }] }
  const command = { decision: "verify_fact", at: at(4), reviewId: uuid(41), confidence, corroborationId: support.id }
  assert.equal(planEvidenceReview(verify(input), command), undefined)
  assert.equal(planEvidenceReview(verify({ ...input, kind: "inference" }), command, support), undefined)
  assert.equal(planEvidenceReview(verify(input), command, { ...support, source: draft.source }), undefined)
  const result = planEvidenceReview(verify(input), command, support)
  assert.equal(result.kind, "verified_fact")
  assert.equal(result.verification, "verified")
  assert.equal(result.history.at(-1).corroborationId, support.id)
  assert.equal(checkIntegrity(result, bytes, at(5)).review, "approved")
  const changed = checkIntegrity(result, otherBytes, at(5))
  assert.equal(changed.review, "unreviewed")
  assert.equal(changed.verification, "unverified")
  assert.equal(changed.kind, "unverified_claim")
  assert.equal(checkIntegrity(changed, bytes, at(6)).review, "unreviewed")
})

test("redaction withholds whole fields containing credentials or personal data", () => {
  for (const value of [
    '"password": "synthetic secret with spaces"', "GEMINI_API_KEY=synthetic", "DB_PASSWORD=synthetic", "refresh_token: dummy",
    "Authorization: Bearer synthetic", "Cookie: synthetic", "session_id: synthetic", "auth code: 000000",
    "-----BEGIN PRIVATE KEY-----\nfixture", "seed phrase: synthetic words", "rtsp://fake:fake@camera.invalid",
    "contact: person@example.invalid", "home address: fixture address", "phone number: synthetic", "eyJhb.xyz.abc",
  ]) assert.deepEqual(redactText(value, "internal"), { status: "redacted", text: "[REDACTED]" }, value)
  assert.deepEqual(redactText("Approved catalog entry", "public"), { status: "unchanged", text: "Approved catalog entry" })
})

test("unknown or restricted sensitivity is blocked and cannot be accepted for review or provider egress", (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => assert.fail("Mind must not make a network request"))
  for (const privacy of [undefined, "unknown", "restricted"]) {
    assert.deepEqual(redactText("Synthetic private payload", privacy), { status: "blocked" })
    if (privacy) assert.equal(approvedEvidence({ privacy }), undefined)
  }
  assert.deepEqual(redactText(new Uint8Array(1), "public"), { status: "blocked" })
  assert.deepEqual(externalTransferDecision(), { allowed: false, reason: "disabled" })
  assert.equal(fetch.mock.callCount(), 0)
})

test("invalid lifecycle transitions, approval without matching evidence and forged history are rejected", () => {
  const source = approvedEvidence()
  const initial = proposal()
  const pending = plan(initial, "submit", 4, 30).next
  assert.equal(plan(initial, "approve", 5, 31, { evidence: [source] }), undefined)
  assert.equal(plan(pending, "activate", 5, 31, { evidence: [source] }), undefined)
  assert.equal(plan(pending, "approve", 5, 31, { evidence: [verify()] }), undefined)
  assert.equal(plan(pending, "approve", 5, 31, { evidence: [{ ...source, id: uuid(64) }] }), undefined)
  assert.equal(plan(pending, "approve", 5, 30, { evidence: [source] }), undefined)
  assert.equal(plan(initial, "expire", 5, 31), undefined)
  const fabricated = { ...initial, revision: 2, state: "active", updatedAt: at(5),
    history: [{ action: "activate", at: at(5), decisionId: uuid(31), revision: 2 }] }
  assert.equal(memorySchema.safeParse(fabricated).success, false)
})

test("confidence changes record assessment provenance without creating a verified fact", () => {
  const evidence = [approvedEvidence()]
  const pending = plan(proposal(), "submit", 4, 30).next
  const next = plan(pending, "change_confidence", 5, 31, { evidence }, { confidence })
  assert.equal(next.expectedRevision, 2)
  assert.equal(next.next.state, "pending_review")
  assert.deepEqual(next.next.confidence, confidence)
  assert.deepEqual(next.next.history.at(-1).confidence, confidence)
  assert.equal(evidence[0].verification, "unverified")
})

test("approved retrieval retains exact evidence lineage and structured filter provenance", async () => {
  const evidence = [approvedEvidence()]
  const memory = active(evidence)
  let received
  const read = createMindReader({ async findApproved(...args) { received = args; return [{ memory, evidence }] } },
    () => Date.parse(at(10)))
  const query = { evidenceId: draft.id, keyword: "catalog", category: "assessment", source: draft.source,
    collectedFrom: at(0), collectedBefore: at(1), verification: "unverified", review: "approved",
    confidence: "high", privacy: "internal", limit: 10 }
  assert.deepEqual(await read(query), { status: "ok", hits: [{ memory, evidence }] })
  assert.deepEqual(received, [query, at(10)])
  assert.deepEqual(await read({ ...query, evidenceId: uuid(63) }), { status: "ok", hits: [] })
  assert.deepEqual(await read({ ...query, privacy: "public" }), { status: "ok", hits: [] })
})

test("derived evidence requires accessible parents and cannot downgrade privacy or introduce cycles", async () => {
  const parent = approvedEvidence()
  const derivative = approvedEvidence({ id: uuid(15), lineage: { type: "derived", parentIds: [parent.id] },
    collectionMethod: "derivation", kind: "inference" })
  const memory = active([parent, derivative])
  assert.equal((await readerOf([{ memory, evidence: [parent, derivative] }])({ limit: 2 })).hits.length, 1)
  const downgraded = { ...derivative, privacy: "public" }
  const linkBack = { ...parent, lineage: { type: "derived", parentIds: [derivative.id] }, collectionMethod: "derivation" }
  for (const evidence of [[parent, downgraded], [linkBack, derivative], [derivative]]) {
    assert.deepEqual(await readerOf([{ memory, evidence }])({ limit: 2 }), { status: "ok", hits: [] })
  }
})

test("verified facts require their current independent corroboration in the retrieval snapshot", async () => {
  const support = approvedEvidence({ id: uuid(10), source: { ...draft.source, id: uuid(11) } })
  const verified = planEvidenceReview(verify({ relations: [{ type: "supports", evidenceId: support.id }] }),
    { decision: "verify_fact", at: at(4), reviewId: uuid(41), confidence, corroborationId: support.id }, support)
  const evidence = [verified, support]
  const memory = active(evidence)
  assert.equal((await readerOf([{ memory, evidence }])({ limit: 2 })).hits.length, 1)
  const changed = checkIntegrity(support, otherBytes, at(7))
  assert.deepEqual(await readerOf([{ memory, evidence: [verified, changed] }])({ limit: 2 }), { status: "ok", hits: [] })
})

test("retrieval excludes revoked, expired, superseded and deleted memory", async () => {
  const evidence = [approvedEvidence()]
  const memory = active(evidence)
  const replacement = active(evidence, 5)
  const revoked = plan(memory, "revoke", 8, 33).next
  const expired = plan(active(evidence, 6, at(8)), "expire", 8, 33).next
  const one = plan(memory, "supersede", 8, 33, { replacement, evidence },
    { replacement: { id: replacement.id, revision: replacement.revision } }).next
  const scheduled = plan(memory, "request_deletion", 8, 33).next
  const deleted = plan(scheduled, "confirm_deletion", 9, 34).next
  for (const record of [revoked, expired, one, scheduled, deleted, active(evidence, 7, at(10))]) {
    assert.deepEqual(await readerOf([{ memory: record, evidence }])({ limit: 5 }), { status: "ok", hits: [] })
  }
  assert.deepEqual(one.replacement, { id: replacement.id, revision: replacement.revision })
  assert.equal(one.history[1].action, "approve")
  assert.equal(scheduled.deletionRequestedAt, at(8))
  assert.equal(deleted.deletedAt, at(9))
  assert.deepEqual(deleted.evidenceIds, [])
  assert.equal(plan(deleted, "activate", 10, 35, { evidence }), undefined)
})

test("retrieval rechecks expiry after storage and rejects unreviewed, private or temporary context", async () => {
  const evidence = [approvedEvidence()]
  const memory = active(evidence, 4, at(12))
  let now = Date.parse(at(10))
  const read = createMindReader({ async findApproved() { now = Date.parse(at(12)); return [{ memory, evidence }] } }, () => now)
  assert.deepEqual(await read({ limit: 1 }), { status: "ok", hits: [] })
  for (const item of [verify(), { ...evidence[0], privacy: "restricted" }, { ...evidence[0], privacy: "unknown" }]) {
    assert.deepEqual(await readerOf([{ memory, evidence: [item] }])({ limit: 1 }), { status: "ok", hits: [] })
  }
  assert.deepEqual(await readerOf([{ memory: { scope: "working_context" }, evidence }])({ limit: 1 }), { status: "unavailable" })
})

test("storage failure, malformed data, or duplicate current revisions fail closed", async () => {
  const memory = active()
  const row = { memory, evidence: [approvedEvidence()] }
  const read = createMindReader({ async findApproved() { throw new Error("private adapter details") } }, () => Date.parse(at(10)))
  assert.deepEqual(await read({ limit: 10 }), { status: "unavailable" })
  assert.deepEqual(await readerOf([row, row])({ limit: 10 }), { status: "unavailable" })
  assert.deepEqual(await readerOf([{ ...row, memory: null }])({ limit: 10 }), { status: "unavailable" })
  assert.deepEqual(await read({ keyword: "password=synthetic", limit: 10 }), { status: "invalid_query" })
  assert.deepEqual(await read({ collectedFrom: at(5), collectedBefore: at(2), limit: 10 }), { status: "invalid_query" })
})

test("Heart never delegates a Mind approval, even to a principal allowed to read Heart", async () => {
  const issuer = "https://synthetic.invalid/auth/v1"
  const principal = { issuer, subject: uuid(40) }
  const audit = []
  const authorize = createHeartGuard({
    admin: principal, adminOrigin: "https://shadowcore.invalid", now: () => Date.parse(at(2)),
    identity: { async verify() { return { ...principal, email: "fxcrypto1invest@gmail.com", emailVerified: true,
      sessionState: "active", sessionId: uuid(41), expiresAt: Date.parse(at(40)) } } },
    grants: { async findCurrent() { return { ...principal, state: "active", role: "SUPER_ADMIN", permissions: ["HEART_READ"] } } },
    audit: { async record(entry) { audit.push(entry) } },
  })
  const request = new Request("https://shadowcore.invalid/internal", { method: "POST", headers: { origin: "https://shadowcore.invalid" } })
  assert.deepEqual(await authorize(request, { action: "heart.read" }), { allowed: true })
  const scope = { record: "memory", recordId: uuid(4), revision: 1, decisionId: uuid(20), approvalId: uuid(21) }
  assert.deepEqual(await checkMindReviewAuthority(request, scope, authorize), { allowed: false, reason: "invalid_operation" })
  assert.deepEqual(await checkMindReviewAuthority(request, scope, async () => assert.fail("Do not substitute a Heart permission")),
    { allowed: false, reason: "invalid_operation" })
  assert.equal(audit.length, 1)
  assert.equal(operationSchema.safeParse({ action: "mind.review", ...scope }).success, false)
  assert.equal(planMemoryTransition(proposal(), { action: "grant_admin", at: at(4), decisionId: uuid(20) }), undefined)
  assert.equal(plan(proposal(), "submit", 4, 20, undefined, { heartPolicy: "changed" }), undefined)
})

test("assessment imports and disabled REA do not become verified evidence automatically", async () => {
  const report = createAssessmentReport({ assessmentId: uuid(1), authorizationRef: uuid(2), authorizedToReview: true,
    tool: "Nmap", observations: [{ title: "Synthetic observation", evidenceRef: uuid(3), observedAt: at(0), reportedSeverity: "low" }] },
  new Date(at(3)))
  assert.equal(report.verification, "imported_unverified")
  assert.equal(createEvidence(report), undefined)
  const result = await offlineReaAdapter.submit({ capability: "review_approved_evidence", approvedEvidenceId: uuid(3) })
  assert.deepEqual(result, { ok: false, reason: "execution_disabled" })
  assert.equal(createEvidence(result), undefined)
})
