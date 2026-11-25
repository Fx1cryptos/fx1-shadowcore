import { test } from "node:test"
import assert from "node:assert/strict"
import { POST } from "../app/api/assessment/route.ts"
import { createSessionCookie } from "../lib/intelligence/session.ts"

const payload = {
  assessmentId: "d7c4a53b-55ea-45d7-93df-f4b10853c577",
  authorizationRef: "93e4c271-ef3c-41c5-91a1-fa94fb0a8657",
  authorizedToReview: true,
  tool: "Nmap",
  observations: [{
    title: "Synthetic evidence for review",
    evidenceRef: "e9106ba2-3abc-4478-90f2-bfeaa9918047",
    observedAt: "2024-01-01T00:00:00Z",
    reportedSeverity: "informational",
  }],
}

test("evidence report requires the operator session and rejects cross-origin submissions", async (t) => {
  const oldKey = process.env.FX1_INTELLIGENCE_OPERATOR_KEY
  const key = "test-assessment-operator-key-long-enough"
  t.after(() => {
    if (oldKey === undefined) delete process.env.FX1_INTELLIGENCE_OPERATOR_KEY
    else process.env.FX1_INTELLIGENCE_OPERATOR_KEY = oldKey
  })
  const cookie = createSessionCookie(key).split(";")[0]
  const send = (data, headers = {}) => POST(new Request("https://app.example/api/assessment", {
    method: "POST", body: JSON.stringify(data), headers: { "x-fx1-request": "1", ...headers },
  }))
  delete process.env.FX1_INTELLIGENCE_OPERATOR_KEY
  assert.equal((await send(payload)).status, 503)
  process.env.FX1_INTELLIGENCE_OPERATOR_KEY = key
  assert.equal((await send(payload)).status, 401)
  assert.equal((await send(payload, { cookie, "sec-fetch-site": "cross-site" })).status, 403)
  const res = await send(payload, { cookie })
  assert.equal(res.status, 200)
  assert.equal(res.headers.get("cache-control"), "no-store")
  const { report } = await res.json()
  assert.equal(report.verification, "imported_unverified")
  assert.equal(report.authorizationRef, payload.authorizationRef)
  assert.deepEqual(report.observations, payload.observations)
  assert.equal("authorizedToReview" in report, false)
})

test("report endpoint rejects out-of-contract, unapproved, and oversized evidence", async (t) => {
  const oldKey = process.env.FX1_INTELLIGENCE_OPERATOR_KEY
  const key = "test-assessment-validation-key-long-enough"
  process.env.FX1_INTELLIGENCE_OPERATOR_KEY = key
  t.after(() => {
    if (oldKey === undefined) delete process.env.FX1_INTELLIGENCE_OPERATOR_KEY
    else process.env.FX1_INTELLIGENCE_OPERATOR_KEY = oldKey
  })
  const cookie = createSessionCookie(key).split(";")[0]
  const observation = payload.observations[0]
  for (const data of [
    { ...payload, authorizedToReview: false },
    { ...payload, authorizationRef: "unscoped" },
    { ...payload, observations: [observation, observation] },
    { ...payload, observations: [{ ...observation, observedAt: "9999-01-01T00:00:00Z" }] },
    { ...payload, observations: [{ ...observation, rawOutput: "unexpected field" }] },
    { ...payload, observations: [{ ...observation, title: "x".repeat(66_000) }] },
  ]) {
    const res = await POST(new Request("https://app.example/api/assessment", {
      method: "POST", body: JSON.stringify(data), headers: { cookie, "x-fx1-request": "1" },
    }))
    assert.equal(res.status, 400)
  }
})

test("only an explicit archive request persists a normalized unverified report", async (t) => {
  const { mkdtemp, readdir, readFile, stat, rm } = await import("node:fs/promises")
  const { tmpdir } = await import("node:os")
  const { join } = await import("node:path")
  const path = await mkdtemp(join(tmpdir(), "fx1-review-archive-"))
  const config = { FX1_INTELLIGENCE_OPERATOR_KEY: "test-archive-operator-key-long-enough", FX1_INTELLIGENCE_DATA_DIR: path }
  const old = Object.fromEntries(Object.keys(config).map(name => [name, process.env[name]]))
  Object.assign(process.env, config)
  t.after(async () => {
    for (const [name, value] of Object.entries(old)) {
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    }
    await rm(path, { recursive: true, force: true })
  })
  const cookie = createSessionCookie(config.FX1_INTELLIGENCE_OPERATOR_KEY).split(";")[0]
  const send = body => POST(new Request("https://app.example/api/assessment", {
    method: "POST", body: JSON.stringify(body), headers: { cookie, "x-fx1-request": "1" },
  }))
  assert.equal((await send(payload)).status, 200)
  assert.deepEqual(await readdir(path), [])
  const response = await send({ ...payload, archive: true })
  assert.equal(response.status, 200)
  const { report, storage } = await response.json()
  assert.equal(storage, "saved")
  const [name, ...extra] = await readdir(path)
  assert.equal(extra.length, 0)
  assert.match(name, /^assessment-review-/)
  const file = join(path, name)
  assert.equal((await stat(file)).mode & 0o777, 0o600)
  assert.deepEqual(JSON.parse(await readFile(file, "utf8")), { version: 1, kind: "assessment-review", report })
  assert.equal(report.verification, "imported_unverified")
  assert.equal("archive" in report, false)
  delete process.env.FX1_INTELLIGENCE_DATA_DIR
  const unavailable = await (await send({ ...payload, archive: true })).json()
  assert.equal(unavailable.storage, "not_configured")
  assert.equal(unavailable.report.verification, "imported_unverified")
})
