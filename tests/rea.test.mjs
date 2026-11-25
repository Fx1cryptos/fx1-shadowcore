import { test } from "node:test"
import assert from "node:assert/strict"
import { getReaDashboard, offlineReaAdapter } from "../lib/rea/adapter.ts"
import { prepareApprovedReaFinding } from "../lib/rea/approved-finding.ts"

test("REA ships offline and refuses all task requests without inventing data", async () => {
  const dashboard = await getReaDashboard()
  assert.deepEqual(dashboard, {
    health: { installation: "not_verified", version: null, connection: "disabled", checkedAt: null },
    capabilities: [],
    recentTasks: [],
  })
  const disabled = { ok: false, reason: "execution_disabled" }
  assert.deepEqual(await offlineReaAdapter.submit({ capability: "review_approved_evidence", approvedEvidenceId: "test-only" }), disabled)
  for (const action of ["status", "cancel", "result"]) {
    assert.deepEqual(await offlineReaAdapter[action]("test-only"), disabled)
  }
})

test("REA dashboard does not query capabilities or tasks for an unverified runtime", async () => {
  const summary = await getReaDashboard({
    ...offlineReaAdapter,
    health: async () => ({ installation: "not_verified", version: null, connection: "disconnected", checkedAt: "2026-11-25T01:00:00Z" }),
    capabilities: async () => assert.fail("Unverified capability read"),
    recentTasks: async () => assert.fail("Unverified task read"),
  })
  assert.deepEqual(summary.capabilities, [])
  assert.deepEqual(summary.recentTasks, [])
  assert.equal(summary.health.connection, "disconnected")
})

test("AI projection requires approval of the exact finding revision and omits raw content", () => {
  const item = {
    id: "e9106ba2-3abc-4478-90f2-bfeaa9918047",
    revision: 2,
    observation: "inventory_review",
    severity: "informational",
    confidence: 0.8,
    observedAt: "2026-11-24T13:00:00Z",
    raw: "example raw output",
  }
  const approval = { state: "approved", findingId: item.id, revision: 2, approvedAt: "2026-11-24T14:00:00Z", note: "example operator note" }
  assert.equal(prepareApprovedReaFinding({ ...item, approvalState: "approved" }, undefined), undefined)
  assert.equal(prepareApprovedReaFinding(item, { ...approval, state: "revoked" }), undefined)
  assert.equal(prepareApprovedReaFinding(item, { ...approval, state: undefined }), undefined)
  assert.equal(prepareApprovedReaFinding({ ...item, confidence: undefined }, approval), undefined)
  assert.equal(prepareApprovedReaFinding({ ...item, confidence: 1.1 }, approval), undefined)
  assert.equal(prepareApprovedReaFinding(item, { ...approval, revision: 1 }), undefined)
  assert.equal(prepareApprovedReaFinding(item, { ...approval, approvedAt: "2026-11-24T12:00:00Z" }), undefined)
  assert.equal(prepareApprovedReaFinding({ ...item, observation: item.raw }, approval), undefined)
  assert.deepEqual(prepareApprovedReaFinding(item, approval), {
    source: "rea",
    findingId: item.id,
    revision: 2,
    approvalState: "approved",
    sourceRef: `rea:finding:${item.id}:2`,
    observation: "inventory_review",
    severity: "informational",
    confidence: 0.8,
    observedAt: item.observedAt,
    approvedAt: approval.approvedAt,
  })
})
