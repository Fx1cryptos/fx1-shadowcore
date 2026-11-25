import { test } from "node:test"
import assert from "node:assert/strict"
import { getAndroidReaReadiness } from "../lib/rea/android-acceptance.ts"
import { getReaDashboard, offlineReaAdapter } from "../lib/rea/adapter.ts"

test("installed Android CLI does not override unsupported host or offline worker state", async () => {
  const diagnostic = getAndroidReaReadiness()
  assert.match(diagnostic.cli, /rea-agents 6\.10\.1 installed/)
  assert.equal(diagnostic.host, "Unsupported Host · android arm")
  const dashboard = await getReaDashboard()
  assert.equal(dashboard.health.connection, "disabled")
  assert.equal(dashboard.health.checkedAt, null)
  assert.deepEqual(dashboard.capabilities, [])
  assert.equal((await offlineReaAdapter.submit({ capability: "review_approved_evidence", approvedEvidenceId: "test-only" })).reason, "execution_disabled")
})

test("engine diagnostic distinguishes missing, unregistered, unsupported, and unconfigured", () => {
  const diagnostic = getAndroidReaReadiness()
  assert.deepEqual(Object.fromEntries(diagnostic.engines.map(({ name, label }) => [name, label])), {
    Hopper: "Missing analysis engine",
    Ghidra: "Missing analysis engine",
    IDA: "Not registered",
    JADX: "Unsupported Host",
    Kuna: "Not configured",
  })
  assert.doesNotMatch(JSON.stringify(diagnostic), /263|204/)
})
