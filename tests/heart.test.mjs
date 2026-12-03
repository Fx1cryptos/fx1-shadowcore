import assert from "node:assert/strict"
import test from "node:test"
import { GET } from "../app/api/admin/heart/route.ts"
import { authorized, createSessionCookie } from "../lib/intelligence/session.ts"
import { createHeartGuard } from "../lib/heart/policy.ts"
import { createHeartStatusHandler } from "../lib/heart/status.ts"
import { createSupabaseIdentityVerifier } from "../lib/heart/supabase.ts"

const now = 1_800_000_000_000
const origin = "https://shadowcore.invalid"
const issuer = "https://project.invalid/auth/v1"
const subject = "11111111-1111-4111-8111-111111111111"
const other = "22222222-2222-4222-8222-222222222222"
const sessionId = "33333333-3333-4333-8333-333333333333"
const deviceId = "44444444-4444-4444-8444-444444444444"
const approvalId = "55555555-5555-4555-8555-555555555555"
const admin = { issuer, subject }
const email = "fxcrypto1invest@gmail.com"
const token = "synthetic.test.token"
const read = { action: "heart.read" }
const revoke = { action: "device.revoke", deviceId, approvalId }

function request(headers = { authorization: `Bearer ${token}` }, method = "GET") {
  return new Request(`${origin}/api/admin/heart`, { headers, method })
}

const mutation = () => request({ authorization: `Bearer ${token}`, origin }, "POST")

function fixture() {
  const value = {
    claims: { iss: issuer, sub: subject, session_id: sessionId, exp: (now + 60000) / 1000, aud: "authenticated" },
    user: { id: subject, email, email_confirmed_at: "2025-01-01T00:00:00Z" },
  }
  const grant = { ...admin, role: "SUPER_ADMIN", state: "active", permissions: ["HEART_READ", "DEVICE_REVOKE", "SYSTEM_STOP"] }
  const session = { active: true }
  const audit = []
  const pending = new Map()
  const clock = { time: now }

  const deps = {
    identity: createSupabaseIdentityVerifier({
      issuer,
      async verifyAccessToken(input) { return input === token ? value : null },
      async isSessionActive(key, id) {
        assert.equal(key.issuer, issuer)
        assert.equal(id, value.claims.session_id)
        return session.active
      },
    }),
    admin,
    adminOrigin: origin,
    now: () => clock.time,
    grants: { async findCurrent() { return grant } },
    audit: { async record(event) { audit.push(event) } },
    approvals: {
      async consumeActive(id, scope) {
        const approval = pending.get(id)
        if (!approval || approval.expiresAt <= clock.time) return false
        if (Object.keys(approval.scope).length !== Object.keys(scope).length ||
            Object.entries(scope).some(([key, val]) => approval.scope[key] !== val)) return false
        // Test-only store: comparison and removal run together before any yield.
        return pending.delete(id)
      },
    },
  }
  const bind = (scope = { ...admin, sessionId, action: revoke.action, deviceId }, expiresAt = now + 5000) =>
    pending.set(approvalId, { scope, expiresAt })
  return { deps, value, grant, session, audit, clock, bind }
}

test("live route stays unconfigured even with synthetic identity and forged admin headers", async () => {
  const reply = await GET(request({ authorization: `Bearer ${token}`, "x-user-role": "SUPER_ADMIN", "x-user-email": email }))
  assert.equal(reply.status, 503)
  assert.equal(reply.headers.get("cache-control"), "private, no-store")
  assert.deepEqual(await reply.json(), { status: "needs_configuration" })
})

test("only a verified, bound administrator with the current grant and explicit permission may read", async () => {
  const f = fixture()
  const authorize = createHeartGuard(f.deps)
  assert.equal((await createHeartStatusHandler(authorize)(request())).status, 200)
  f.grant.role = "MEMBER"
  const denied = await createHeartStatusHandler(authorize)(request())
  assert.equal(denied.status, 403)
  assert.deepEqual(await denied.json(), { status: "forbidden" })
  f.grant.role = "SUPER_ADMIN"
  f.grant.permissions = []
  assert.deepEqual(await authorize(request(), read), { allowed: false, reason: "missing_permission" })
  assert.deepEqual(f.audit.map(({ decision, reason }) => [decision, reason]), [
    ["allowed", undefined], ["denied", "admin_required"], ["denied", "missing_permission"],
  ])
  const records = JSON.stringify(f.audit)
  for (const privateValue of [email, sessionId, token, approvalId]) assert.equal(records.includes(privateValue), false)
})

test("legacy operator cookie grants legacy access but does not authenticate to Heart", async () => {
  const key = "an-isolated-test-key-never-configured-on-the-server"
  const [cookie] = createSessionCookie(key).split(";")
  const req = request({ cookie, "x-user-role": "SUPER_ADMIN" })
  assert.equal(authorized(req, key), true)
  const { deps, audit } = fixture()
  const reply = await createHeartStatusHandler(createHeartGuard(deps))(req)
  assert.equal(reply.status, 401)
  assert.equal(audit[0].actor, undefined)
})

test("invalid verifier output, account mismatch and inactive or expired sessions are denied", async (t) => {
  const cases = [
    ["issuer mismatch", "invalid_identity", ({ value }) => { value.claims.iss = "https://other.invalid/auth/v1" }],
    ["mismatched subject and user", "invalid_identity", ({ value }) => { value.user.id = other }],
    ["unauthenticated audience", "invalid_identity", ({ value }) => { value.claims.aud = "anon" }],
    ["same verified email on a different subject", "admin_required", ({ value }) => { value.user.id = value.claims.sub = other }],
    ["unconfirmed email", "admin_required", ({ value }) => { value.user.email_confirmed_at = null }],
    ["different verified email", "admin_required", ({ value }) => { value.user.email = "different@example.invalid" }],
    ["expiry equals now", "expired_session", ({ value }) => { value.claims.exp = now / 1000 }],
    ["invalid expiry", "invalid_identity", ({ value }) => { value.claims.exp = Infinity }],
    ["revoked session", "revoked_session", ({ session }) => { session.active = false }],
    ["revoked role", "revoked_grant", ({ grant }) => { grant.state = "revoked" }],
    ["grant for different subject", "admin_required", ({ grant }) => { grant.subject = other }],
    ["no role assignment", "admin_required", ({ deps }) => { deps.grants.findCurrent = async () => null }],
  ]
  for (const [name, reason, edit] of cases) await t.test(name, async () => {
    const f = fixture()
    edit(f)
    assert.deepEqual(await createHeartGuard(f.deps)(request(), read), { allowed: false, reason })
  })
})

test("operations are deny by default and the approval cannot authorize a different action, session or device", async () => {
  const f = fixture()
  const authorize = createHeartGuard(f.deps)
  const req = mutation()
  f.bind()
  assert.deepEqual(await authorize(req, { action: "camera.start" }), { allowed: false, reason: "invalid_operation" })
  assert.deepEqual(await authorize(request({ authorization: `Bearer ${token}`, origin }), revoke),
    { allowed: false, reason: "invalid_operation" })
  assert.deepEqual(await authorize(request(undefined, "POST"), revoke), { allowed: false, reason: "invalid_origin" })
  assert.deepEqual(await authorize(req, { action: "system.stop", approvalId }), { allowed: false, reason: "approval_required" })
  assert.deepEqual(await authorize(req, { ...revoke, deviceId: other }), { allowed: false, reason: "approval_required" })
  f.value.claims.session_id = other
  assert.deepEqual(await authorize(req, revoke), { allowed: false, reason: "approval_required" })
  f.value.claims.session_id = sessionId
  f.clock.time = now + 5000
  assert.deepEqual(await authorize(req, revoke), { allowed: false, reason: "approval_required" })
})

test("concurrent approval replay yields exactly one authorization", async () => {
  const f = fixture()
  f.bind()
  const authorize = createHeartGuard(f.deps)
  const req = mutation()
  const outcomes = await Promise.all([authorize(req, revoke), authorize(req, revoke)])
  assert.equal(outcomes.filter((entry) => entry.allowed).length, 1)
  assert.equal(outcomes.filter((entry) => entry.reason === "approval_required").length, 1)
  assert.deepEqual(await authorize(req, revoke), { allowed: false, reason: "approval_required" })
})

test("no privileged decision is issued when a trusted dependency fails", async () => {
  const f = fixture()
  f.deps.grants.findCurrent = async () => { throw new Error("private store error") }
  const authorize = createHeartGuard(f.deps)
  const reply = await createHeartStatusHandler(authorize)(request())
  assert.equal(reply.status, 503)
  assert.deepEqual(await reply.json(), { status: "unavailable" })
  assert.equal(f.audit[0].reason, "unavailable")

  const g = fixture()
  g.deps.audit.record = async () => { throw new Error("private audit error") }
  assert.deepEqual(await createHeartGuard(g.deps)(request(), read), { allowed: false, reason: "unavailable" })

  const h = fixture()
  h.deps.approvals = undefined
  const req = mutation()
  assert.deepEqual(await createHeartGuard(h.deps)(req, revoke), { allowed: false, reason: "approval_required" })
})

test("a session that expires during audit does not receive an authorization", async () => {
  const f = fixture()
  const record = f.deps.audit.record
  f.deps.audit.record = async (event) => {
    await record(event)
    f.clock.time = now + 60000
  }
  assert.deepEqual(await createHeartGuard(f.deps)(request(), read), { allowed: false, reason: "expired_session" })
  assert.equal(f.audit.at(-1).reason, "expired_session")
})
