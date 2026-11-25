import { test } from "node:test"
import assert from "node:assert/strict"
import { parseEnrollmentCandidate, parseInventory, reviewEvidenceReceipt } from "../lib/worker/evidence-contract.ts"

const workerId = "d7c4a53b-55ea-45d7-93df-f4b10853c577"
const other = "93e4c271-ef3c-41c5-91a1-fa94fb0a8657"
const certificateSha256 = "a".repeat(64)
const platform = { os: "linux", architecture: "x86_64", runtime: "native" }
const observedAt = "2026-11-25T01:00:00Z"
const receivedAt = new Date("2026-11-25T01:00:15Z")
const binding = { workerId, certificateSha256, active: true }

test("enrollment candidates never enroll devices or enable execution", () => {
  const input = { protocol: 1, workerId, platform, certificateSha256 }
  assert.equal(parseEnrollmentCandidate(input).enrollment, "Not enabled")
  assert.equal(parseEnrollmentCandidate(input).execution, "Disabled")
  for (const p of [{ ...platform, runtime: "proot" }, { ...platform, architecture: "arm64" }, { ...platform, os: "android" }]) {
    assert.equal(parseEnrollmentCandidate({ ...input, platform: p }).compatibility, "unsupported")
  }
  assert.equal(parseEnrollmentCandidate({ ...input, command: "arbitrary" }), undefined)
})

test("inventory requires trusted peer binding and freshness; listed versions remain unverified", () => {
  const entry = { name: "Sherlock", state: "reported_present", version: "0.16.2" }
  const input = { protocol: 1, workerId, platform, observedAt, tools: [entry] }
  assert.equal(parseInventory(input, binding, certificateSha256, receivedAt).verification, "reported_unverified")
  assert.equal(parseInventory(input, binding, "b".repeat(64), receivedAt), undefined)
  assert.equal(parseInventory({ ...input, workerId: other }, binding, certificateSha256, receivedAt), undefined)
  assert.equal(parseInventory(input, binding, certificateSha256, new Date("2026-11-25T01:03:00Z")), undefined)
  assert.equal(parseInventory({ ...input, tools: [entry, entry] }, binding, certificateSha256, receivedAt), undefined)
  assert.equal(parseInventory({ ...input, tools: [{ name: "Sherlock", state: "missing", version: "0.16.2" }] }, binding, certificateSha256, receivedAt), undefined)
})

test("evidence receipt requires exact active approval and emits metadata-only audit data", () => {
  const fields = { authorizationRef: other, scopeRef: workerId, evidenceRef: "e9106ba2-3abc-4478-90f2-bfeaa9918047", sha256: "b".repeat(64) }
  const input = { protocol: 1, workerId, observedAt, ...fields }
  const approval = { ...fields, workerId, active: true }
  const accepted = reviewEvidenceReceipt(input, binding, certificateSha256, approval, receivedAt)
  assert.equal(accepted.evidence.verification, "imported_unverified")
  assert.deepEqual(accepted.audit, { action: "evidence_receipt_validated", workerId, authorizationRef: fields.authorizationRef, scopeRef: fields.scopeRef, evidenceRef: fields.evidenceRef, receivedAt: receivedAt.toISOString() })
  for (const invalid of [{ ...approval, active: false }, { ...approval, workerId: other }, { ...approval, scopeRef: other }, { ...approval, sha256: "c".repeat(64) }]) {
    assert.equal(reviewEvidenceReceipt(input, binding, certificateSha256, invalid, receivedAt), undefined)
  }
  assert.equal(reviewEvidenceReceipt({ ...input, output: "raw" }, binding, certificateSha256, approval, receivedAt), undefined)
})
