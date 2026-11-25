import { test } from "node:test"
import assert from "node:assert/strict"
import { createAssessmentReport } from "../lib/assessment/report.ts"
import { sherlockReadiness } from "../lib/assessment/sherlock.ts"
import { POST } from "../app/api/assessment/route.ts"
import { createSessionCookie } from "../lib/intelligence/session.ts"

const now = new Date("2024-07-01T12:00:00Z")
const item = { evidenceRef: "e9106ba2-3abc-4478-90f2-bfeaa9918047", sourceUrl: "https://example.com/users/fixture", observedAt: "2024-07-01T10:00:02Z", status: "found" }
const fixture = {
  assessmentId: "d7c4a53b-55ea-45d7-93df-f4b10853c577", authorizationRef: "93e4c271-ef3c-41c5-91a1-fa94fb0a8657",
  authorizedToReview: true, tool: "Sherlock", toolVersion: "0.16.2", username: "fixture",
  investigationPurpose: "Authorized synthetic evidence review", executedAt: "2024-07-01T10:00:00Z",
  provenance: "external_sherlock_report", observations: [item],
}

test("Sherlock readiness separates unsupported, unavailable and missing dependency states", () => {
  const worker = { os: "linux", architecture: "x86_64", checkedAt: now.toISOString(), dependenciesVerified: true }
  assert.equal(sherlockReadiness().health, "Never checked")
  assert.equal(sherlockReadiness({ ...worker, os: "android" }).compatibility, "Unsupported worker")
  assert.equal(sherlockReadiness({ ...worker, architecture: "arm64" }).version, null)
  assert.equal(sherlockReadiness({ ...worker, dependenciesVerified: false, executableVersion: "0.16.2" }).health, "Dependencies not verified")
  assert.equal(sherlockReadiness(worker).health, "Executable or version unavailable")
  assert.equal(sherlockReadiness({ ...worker, executableVersion: "0.16.2" }).version, "0.16.2")
  assert.equal(sherlockReadiness({ ...worker, executableVersion: "0.16.2" }).execution, "Disabled")
})

test("Sherlock evidence preserves provenance and never promotes a match to a verified identity", () => {
  for (const status of ["found", "not_found", "unavailable", "inconclusive"]) {
    const report = createAssessmentReport({ ...fixture, observations: [{ ...item, status }] }, now)
    assert.equal(report.verification, "imported_unverified")
    assert.equal(report.identityAssessment, "username_match_is_not_identity_proof")
    assert.equal(report.username, fixture.username)
    assert.equal(report.toolVersion, fixture.toolVersion)
    assert.equal(report.authorizationRef, fixture.authorizationRef)
    assert.equal(report.provenance, "external_sherlock_report")
    assert.deepEqual(report.observations, [{ ...item, status }])
  }
})

test("Sherlock rejects bulk input, private fields, missing approval and malformed diagnostics", () => {
  for (const data of [
    { username: ["fixture", "other"] }, { username: "-option" }, { username: "one two" }, { username: "me@example.com" },
    { authorizedToReview: false }, { authorizationRef: undefined }, { investigationPurpose: " " },
    { provenance: "verified_worker" }, { accountToken: "unused" }, { executedAt: "2024-07-01T11:00:00Z" },
    { observations: [{ ...item, status: "verified" }] }, { observations: Array(101).fill(item) },
    { observations: [item, { ...item, evidenceRef: fixture.assessmentId, sourceUrl: "https://EXAMPLE.com/users/fixture/" }] },
  ]) assert.equal(createAssessmentReport({ ...fixture, ...data }, now), undefined)
})

test("Sherlock rejects unsafe source URL forms", () => {
  for (const sourceUrl of [
    "http://example.com", "https://user:password@example.com/", "https://example.com/?token=abc",
    "https://example.com/#fragment", "https://127.0.0.1/", "https://[::1]/", "https://localhost/",
    "https://server.internal/", "https://example.com:8443/", "file:///etc/hosts", "https://example.com\\@localhost/",
  ]) assert.equal(createAssessmentReport({ ...fixture, observations: [{ ...item, sourceUrl }] }, now), undefined)
})

test("Sherlock import is operator-only, rejects cross-site requests, and has no job controls", async (t) => {
  const key = "test-sherlock-operator-key-not-a-secret"
  const previous = process.env.FX1_INTELLIGENCE_OPERATOR_KEY
  process.env.FX1_INTELLIGENCE_OPERATOR_KEY = key
  t.after(() => {
    if (previous === undefined) delete process.env.FX1_INTELLIGENCE_OPERATOR_KEY
    else process.env.FX1_INTELLIGENCE_OPERATOR_KEY = previous
  })
  const cookie = createSessionCookie(key).split(";")[0]
  const send = (payload, headers = {}) => POST(new Request("https://example.com/api/assessment", {
    method: "POST", body: JSON.stringify(payload), headers: { "x-fx1-request": "1", ...headers },
  }))
  assert.equal((await send(fixture)).status, 401)
  assert.equal((await send(fixture, { cookie, "sec-fetch-site": "cross-site" })).status, 403)
  for (const action of ["submit", "cancel", "timeout"]) assert.equal((await send({ ...fixture, action }, { cookie })).status, 400)
  const response = await send(fixture, { cookie })
  assert.equal(response.headers.get("cache-control"), "no-store")
  assert.equal((await response.json()).report.verification, "imported_unverified")
})
