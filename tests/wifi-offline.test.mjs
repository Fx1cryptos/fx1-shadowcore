import test from "node:test"
import assert from "node:assert/strict"
import { randomUUID } from "node:crypto"
import { createOfflineWifi } from "../lib/wifi/offline.ts"
import { maxCaptureBytes, maxRecords, validateCapture } from "../lib/wifi/pcap.ts"
import { hashContent } from "../lib/mind/evidence.ts"
import { radioPermissions } from "../lib/heart/contracts.ts"

function pcap(types = [0, 4, 8, 12], little = true) {
  const payload = Buffer.from("synthetic-private-payload")
  const length = 2 + payload.length
  const b = Buffer.alloc(24 + types.length * (16 + length))
  const u32 = little ? b.writeUInt32LE.bind(b) : b.writeUInt32BE.bind(b)
  const u16 = little ? b.writeUInt16LE.bind(b) : b.writeUInt16BE.bind(b)
  u32(0xa1b2c3d4, 0); u16(2, 4); u16(4, 6); u32(65535, 16); u32(105, 20)
  types.forEach((fc, n) => { const i = 24 + n * (16 + length); u32(length, i + 8); u32(length, i + 12)
    b[i + 16] = fc; payload.copy(b, i + 18) })
  return b
}

function fixture() {
  const admin = { issuer: "https://example.invalid/auth", subject: randomUUID() }, sessionId = randomUUID()
  const req = new Request("https://example.invalid/private", { method: "POST", headers: { origin: "https://example.invalid" } })
  const audit = [], approvals = new Map(), bytes = pcap(), sha256 = hashContent(bytes).hex
  const targetRef = randomUUID(), artifactId = randomUUID()
  const state = { now: 1000, reserve: true, permission: null, auditFail: false }
  const heart = { admin, adminOrigin: "https://example.invalid", now: () => state.now,
    identity: { verify: async () => ({ ...admin, sessionId, email: "fxcrypto1invest@gmail.com", emailVerified: true,
      expiresAt: 20000, sessionState: "active" }) },
    grants: { findCurrent: async () => ({ ...admin, sessionId, expiresAt: 15000, permissions: [state.permission],
      state: "active", role: "SUPER_ADMIN" }) },
    approvals: { consumeActive: async (id, scope) => {
      assert.deepEqual(scope, approvals.get(id)); return approvals.delete(id)
    } },
    audit: { record: async e => { if (state.auditFail) throw Error(); audit.push(e) } } }
  const store = { issue: async (approvalId, scope) => ({ id: randomUUID(), state: "active", startsAt: 1000,
    expiresAt: 2000, scope, approvalId }), reserveUnit: async () => state.reserve }
  const service = createOfflineWifi(heart, store)
  function op(action, fields = {}) {
    const scope = { action, targetRef, expiresAt: 5000, limits: { durationMs: 1500, maxItems: 10, maxBytes: 16384 },
      ...(action === "wifi.report_access" ? {} : { artifactId, sha256 }), ...fields }
    const approvalId = randomUUID()
    approvals.set(approvalId, structuredClone({ ...scope, ...admin, sessionId }))
    state.permission = radioPermissions[action]
    return { ...scope, approvalId }
  }
  return { req, state, heart, store, service, op, bytes, audit, sha256 }
}
test("three separate approvals gate immutable capture, analysis lineage and restricted report", async t => {
  const fetch = t.mock.method(globalThis, "fetch", () => assert.fail("network not allowed"))
  const f = fixture(), s = f.service, imp = f.op("wifi.offline_import")
  const source = await s.importCapture(f.req, imp, f.bytes)
  f.bytes.fill(0)
  assert.equal(await s.importCapture(f.req, imp, f.bytes), undefined)
  assert.equal(await s.analyze(f.req, imp), undefined)
  assert.equal(await s.analyze(f.req, f.op("wifi.analysis", { targetRef: randomUUID() })), undefined)
  const { reportId } = await s.analyze(f.req, f.op("wifi.analysis"))
  const read = f.op("wifi.report_access", { reportId })
  const report = await s.readReport(f.req, read)
  assert.deepEqual(report.findings.counts, { management: 1, control: 1, data: 1, unknown: 1 })
  assert.equal(report.source.digest.hex, f.sha256)
  assert.deepEqual(report.evidence.lineage.parentIds, [source.evidenceId])
  assert.equal(report.evidence.verification, "unverified")
  assert.equal(report.evidence.review, "unreviewed")
  assert.deepEqual(report.evidence.digest, hashContent(Buffer.from(JSON.stringify(report.findings))))
  assert.ok(!JSON.stringify([report, f.audit]).includes("synthetic-private-payload"))
  assert.equal(await s.readReport(f.req, read), undefined)
  assert.equal(fetch.mock.callCount(), 0)
})
test("offline intake denies changed bytes, missing or mismatched leases, expiry, audit and cancellation", async () => {
  for (const fail of ["digest", "missing", "scope", "revoked", "expired", "abort", "grant", "audit", "budget"]) {
    const f = fixture()
    const op = f.op("wifi.offline_import", fail === "budget" ? { limits: { durationMs: 1500, maxBytes: 24, maxItems: 10 } } : {})
    let service = f.service, req = f.req
    if (fail === "digest") f.bytes[25]++
    if (fail === "missing") service = createOfflineWifi(f.heart)
    if (fail === "scope") { const issue = f.store.issue; f.store.issue = async (...args) => {
      const lease = await issue(...args); lease.scope.action = "wifi.discovery"; return lease } }
    if (fail === "revoked") f.state.reserve = false
    if (fail === "expired") f.store.reserveUnit = async () => { f.state.now = 2000; return true }
    if (fail === "abort") req = new Request(req, { signal: AbortSignal.abort() })
    if (fail === "grant") f.state.permission = "WIFI_ANALYSIS"
    if (fail === "audit") f.state.auditFail = true
    assert.equal(await service.importCapture(req, op, f.bytes), undefined, fail)
  }
})
test("enforces pcap endianness, structure, record, time and memory bounds", () => {
  const valid = pcap([0])
  const check = data => validateCapture(data, maxRecords, () => true)
  assert.deepEqual(check(pcap([0], false)), [40])
  assert.deepEqual(check(pcap([])), [])
  for (const data of [Buffer.alloc(0), Buffer.alloc(maxCaptureBytes + 1), valid.subarray(0, -1),
    Buffer.concat([valid, Buffer.of(1)]), pcap(Array(maxRecords + 1).fill(0))]) assert.equal(check(data), undefined)
  for (const [off, value] of [[0, 0], [20, 1], [16, 0], [28, 1000000], [32, 1], [36, 0]]) {
    const data = Buffer.from(valid); data.writeUInt32LE(value, off); assert.equal(check(data), undefined)
  }
  assert.equal(validateCapture(valid, 0, () => true), undefined)
  assert.equal(validateCapture(valid, 1, () => false), undefined)
})
