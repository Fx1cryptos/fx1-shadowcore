import { test } from "node:test"
import assert from "node:assert/strict"
import { decodeAndroidHealthReport, decodeAndroidTaskSnapshot, decodeAndroidTaskResult } from "../lib/rea/android-worker-contract.ts"

const workerId = "d7c4a53b-55ea-45d7-93df-f4b10853c577"
const otherId = "93e4c271-ef3c-41c5-91a1-fa94fb0a8657"
const taskId = "e9106ba2-3abc-4478-90f2-bfeaa9918047"
const mockedNow = new Date("2026-11-25T01:00:00Z")
const report = {
  protocol: 1, workerId, observedAt: "2026-11-25T00:59:30Z",
  runtime: { environment: "termux", machine: "armv8l", userlandAbi: "arm", kernelVersion: "5.4.1", nodeVersion: "v26.13.1", pythonVersion: "3.14.10" },
  rea: { presence: "present", version: null },
  capabilities: [],
}

test("Android reports preserve machine and userland separately and cannot verify REA", () => {
  assert.deepEqual(decodeAndroidHealthReport(report, workerId, mockedNow), { verification: "unverified", report })
  const proot = { ...report, runtime: { ...report.runtime, environment: "kali_proot", userlandAbi: "unknown" } }
  assert.equal(decodeAndroidHealthReport(proot, workerId, mockedNow).verification, "unverified")
  const discovery = { ...report, rea: { presence: "present", version: "v1.2.3" }, capabilities: ["review_approved_evidence"] }
  assert.equal(decodeAndroidHealthReport(discovery, workerId, mockedNow).verification, "unverified")
})

test("health decoder rejects malformed, stale, mismatched, and unsupported reports", () => {
  assert.equal(decodeAndroidHealthReport(report, otherId, mockedNow), undefined)
  for (const invalid of [
    { ...report, protocol: 2 },
    { ...report, observedAt: "2026-11-25T00:57:00Z" },
    { ...report, observedAt: "2026-11-25T01:01:00Z" },
    { ...report, installation: "verified" },
    { ...report, runtime: { ...report.runtime, userlandAbi: "armv8l" } },
    { ...report, rea: { presence: "present", version: "unstructured output" } },
    { ...report, capabilities: ["review_approved_evidence"] },
    { ...report, rea: { presence: "present", version: "v1.2.3" }, capabilities: ["run-command"] },
  ]) {
    assert.equal(decodeAndroidHealthReport(invalid, workerId, mockedNow), undefined)
  }
})

test("task snapshots and result references match the worker and completed task", () => {
  const identity = { workerId, taskId }
  const base = { protocol: 1, ...identity, capability: "review_approved_evidence", submittedAt: "2026-11-25T00:59:00Z", updatedAt: "2026-11-25T01:00:00Z" }
  const result = { protocol: 1, ...identity, completedAt: "2026-11-25T00:59:15Z", findingIds: [otherId] }
  assert.equal(decodeAndroidTaskSnapshot({ ...base, state: "running" }, { ...identity, taskId: otherId }), undefined)
  assert.equal(decodeAndroidTaskSnapshot({ ...base, state: "running", command: "arbitrary" }, identity), undefined)
  assert.equal(decodeAndroidTaskSnapshot({ ...base, state: "completed", updatedAt: "2026-11-25T00:58:00Z" }, identity), undefined)
  const cancelled = decodeAndroidTaskSnapshot({ ...base, state: "cancelled" }, identity)
  assert.equal(decodeAndroidTaskResult(result, identity, cancelled), undefined)
  const completed = decodeAndroidTaskSnapshot({ ...base, state: "completed" }, identity)
  assert.deepEqual(decodeAndroidTaskResult(result, identity, completed), result)
  assert.equal(decodeAndroidTaskResult({ ...result, workerId: otherId }, identity, completed), undefined)
  assert.equal(decodeAndroidTaskResult({ ...result, findingIds: [otherId, otherId] }, identity, completed), undefined)
  assert.equal(decodeAndroidTaskResult({ ...result, approvalState: "approved" }, identity, completed), undefined)
})
