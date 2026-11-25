import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdtemp, readdir, readFile, rm, stat, chmod } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import https from "node:https"
import { EventEmitter } from "node:events"
import { Readable } from "node:stream"
import { createAdapters } from "../lib/intelligence/adapters.ts"
import { createIntelligenceService } from "../lib/intelligence/service.ts"
import { saveRecord } from "../lib/intelligence/storage.ts"
import { GET, POST } from "../app/api/intelligence/route.ts"

const key = "mock-provider-key"
const now = 1_770_000_000_000
const target = "203.0.113.5"
const cveId = "CVE-2024-0001"
const ok = (data) => Response.json(data)
const cve = (id = cveId) => ({
  format: "NVD_CVE", vulnerabilities: [{ cve: {
    id, published: "2024-01-01", lastModified: "2024-01-02", vulnStatus: "Analyzed",
    descriptions: [{ lang: "en", value: "Mock CVE record" }],
    metrics: {
      cvssMetricV31: [{ source: "nvd@nist.gov", type: "Primary", cvssData: { baseScore: 7.5, baseSeverity: "HIGH" } }],
      cvssMetricV2: [{ type: "Secondary", baseSeverity: "MEDIUM", cvssData: { baseScore: 5 } }],
    },
  } }],
})

test("Shodan requests only indexed host metadata and allows listed credits", async () => {
  const modules = createAdapters(async (input, init) => {
    const url = new URL(input)
    assert.equal(url.origin, "https://api.shodan.io")
    assert.equal(url.searchParams.get("key"), key)
    assert.equal(init.redirect, "error")
    if (url.pathname === "/api-info") return ok({ plan: "test", query_credits: 12, scan_credits: 1, key })
    assert.equal(url.pathname, `/shodan/host/${target}`)
    assert.equal(url.searchParams.get("minify"), "true")
    return ok({ ip_str: target, ports: [443, 80, 80], hostnames: ["test.example"], data: ["raw banner"], org: key })
  })
  let time = now
  const service = createIntelligenceService({ SHODAN_API_KEY: key }, modules, () => time)
  assert.deepEqual((await service.check("shodan")).status.usage, { "Query credits": 12, "Scan credits": 1 })
  time += 2000
  const result = await service.lookup("shodan", target)
  assert.equal(result.value.outcome, "found")
  assert.ok(result.value.facts.some(({ value }) => value === "80, 443"))
  assert.doesNotMatch(JSON.stringify(result), /mock-provider-key|raw banner/)
})

test("default Shodan transport keeps the keyed URL out of framework fetch", async (t) => {
  t.mock.method(globalThis, "fetch", async () => assert.fail("Framework fetch must not receive the Shodan key"))
  let status = 200
  const get = t.mock.method(https, "get", (url, options, onResponse) => {
    assert.equal(url.origin, "https://api.shodan.io")
    assert.equal(url.pathname, "/api-info")
    assert.equal(url.searchParams.get("key"), key)
    assert.ok(options.signal instanceof AbortSignal)
    const response = Readable.from([Buffer.from(JSON.stringify({ plan: "mock", query_credits: 5 }))])
    response.statusCode = status
    response.headers = { "retry-after": "33", location: "https://redirect.example/" }
    queueMicrotask(() => onResponse(response))
    return new EventEmitter()
  })
  const { shodan } = createAdapters()
  assert.deepEqual(await shodan.health(key), { usage: { "Query credits": 5 } })
  status = 302
  await assert.rejects(shodan.health(key), { status: 302 })
  status = 429
  await assert.rejects(shodan.health(key), { status: 429, retryAfter: 33 })
  assert.equal(get.mock.callCount(), 3)
})

test("HIBP checks subscription, enforces exact verified scope and discards aliases and breach names", async () => {
  const requests = []
  const { hibp } = createAdapters(async (input, init) => {
    const url = new URL(input)
    requests.push(url.pathname)
    assert.equal(url.search, "")
    assert.equal(init.headers["hibp-api-key"], key)
    assert.equal(init.headers["user-agent"], "FX1-ShadowCore")
    if (url.pathname.endsWith("subscription/status")) return ok({ SubscriptionName: "Mock" })
    if (url.pathname.endsWith("subscribedDomains")) return ok([{ DomainName: "example.com" }])
    assert.equal(url.pathname, "/api/v3/breachedDomain/example.com")
    return ok({ privateAlias: ["PrivateBreach"], anotherAlias: ["PrivateBreach", "SecondBreach"] })
  })
  await hibp.health(key)
  await assert.rejects(hibp.lookup(key, "sub.example.com"), { status: 403 })
  assert.equal(requests.length, 2)
  const result = await hibp.lookup(key, "example.com")
  assert.equal(hibp.validate("user@example.com"), undefined)
  assert.deepEqual(result.facts.map(({ value }) => value), ["2", "2"])
  assert.doesNotMatch(JSON.stringify(result), /privateAlias|PrivateBreach|anotherAlias/)
})

test("GreyNoise uses authenticated ping and preserves no record as a distinct lookup outcome", async () => {
  const { greynoise } = createAdapters(async (input, init) => {
    const url = new URL(input)
    assert.equal(init.headers.key, key)
    if (url.pathname === "/ping") return ok({ message: "pong", address: target })
    assert.equal(url.pathname, `/v3/community/${target}`)
    return new Response("provider error intentionally discarded", { status: 404 })
  })
  assert.deepEqual(await greynoise.health(key), {})
  assert.equal((await greynoise.lookup(key, target)).outcome, "not_found")
})

test("NVD keys requests, normalizes published CVSS and rejects mismatched evidence", async () => {
  let payload = cve()
  const { nvd } = createAdapters(async (input, init) => {
    const url = new URL(input)
    assert.equal(url.pathname, "/rest/json/cves/2.0")
    assert.equal(url.searchParams.get("cveId"), cveId)
    assert.equal(init.headers.apiKey, key)
    return ok(payload)
  })
  await nvd.health(key)
  const result = await nvd.lookup(key, nvd.validate("cve-2024-0001"))
  assert.ok(result.facts.some(({ value }) => value === "7.5 / 10 · HIGH"))
  assert.ok(result.facts.some(({ value }) => value === "5 / 10 · MEDIUM"))
  payload = cve("CVE-2024-0002")
  await assert.rejects(nvd.lookup(key, cveId), { reason: "invalid_response" })
  payload = { format: "NVD_CVE", vulnerabilities: [] }
  assert.equal((await nvd.lookup(key, cveId)).outcome, "not_found")
  const rejected = createAdapters(async () => new Response(null, { status: 404, headers: { message: "Invalid apiKey " + key } }))
  const service = createIntelligenceService({ NVD_API_KEY: key }, rejected, () => now)
  assert.equal((await service.check("nvd")).status.connection, "authentication_failed")
  assert.doesNotMatch(JSON.stringify(service.statuses()), /mock-provider-key/)
})

test("provider failures are isolated, cooldown is honored, and timestamps reflect checks", async () => {
  let time = now
  let greyCalls = 0
  const fetcher = async (input) => {
    const url = new URL(input)
    if (url.hostname === "api.shodan.io") return new Response("raw " + key, { status: 401 })
    if (url.hostname === "api.greynoise.io") return ++greyCalls === 1
      ? new Response("quota", { status: 429, headers: { "retry-after": "100" } })
      : ok({ message: "pong" })
    if (url.hostname === "services.nvd.nist.gov") return ok(cve())
    assert.fail("Missing credentials must not call the upstream service")
  }
  const env = { SHODAN_API_KEY: key, GREYNOISE_API_KEY: key, NVD_API_KEY: key }
  const service = createIntelligenceService(env, createAdapters(fetcher), () => time)
  assert.equal((await service.check("hibp")).status.connection, "needs_configuration")
  assert.equal((await service.check("shodan")).status.connection, "authentication_failed")
  assert.equal((await service.check("greynoise")).status.retryAfterSeconds, 100)
  assert.equal((await service.check("greynoise")).status.connection, "rate_limited")
  assert.equal(greyCalls, 1)
  assert.equal((await service.check("nvd")).status.lastSuccessAt, new Date(now).toISOString())
  time += 100_000
  assert.equal((await service.check("greynoise")).status.connection, "connected")
  env.NVD_API_KEY = "rotated-fixture"
  assert.equal(service.statuses().find(({ id }) => id === "nvd").connection, "unchecked")
  assert.doesNotMatch(JSON.stringify(service.statuses()), /mock-provider-key|rotated-fixture/)
})

test("request deadlines and malformed upstream payloads produce distinct failures", async () => {
  const hung = (_url, { signal }) => new Promise((_, reject) => {
    const keepAlive = setTimeout(() => reject(new Error("test timeout")), 500)
    signal.addEventListener("abort", () => { clearTimeout(keepAlive); reject(signal.reason) }, { once: true })
  })
  const env = { GREYNOISE_API_KEY: key }
  for (const [fetcher, expected] of [
    [hung, "timeout"],
    [async () => new Response("<html>"), "invalid_response"],
    [async () => ok({}), "invalid_response"],
    [async () => new Response("x".repeat(2_000_001)), "invalid_response"],
    [async () => { throw new Error("network") }, "unavailable"],
    [async () => new Response(null, { status: 403 }), "access_denied"],
  ]) {
    const service = createIntelligenceService(env, createAdapters(fetcher, 15), () => now)
    assert.equal((await service.check("greynoise")).status.connection, expected)
  }
})

test("archive writes normalized records with owner-only permissions and rejects unsafe paths", async () => {
  const path = await mkdtemp(join(tmpdir(), "fx1-storage-"))
  try {
    const record = { kind: "evidence", evidence: { provider: "hibp", target: "example.com", retrievedAt: new Date(now).toISOString(), outcome: "not_found", facts: [] } }
    assert.equal(await saveRecord(record, ""), "not_configured")
    assert.equal(await saveRecord(record, "."), "failed")
    assert.equal(await saveRecord(record, path), "saved")
    const [filename] = await readdir(path)
    const fullPath = join(path, filename)
    assert.equal((await stat(fullPath)).mode & 0o777, 0o600)
    assert.deepEqual(JSON.parse(await readFile(fullPath, "utf8")), { version: 1, ...record })
    await chmod(path, 0o755)
    assert.equal(await saveRecord(record, path), "failed")
  } finally {
    await rm(path, { recursive: true, force: true })
  }
})

test("route keeps provider calls private, validates scope and protects sessions", async (t) => {
  // The route creates its fetch adapter at import time. Remove all credentials so no route can reach upstream.
  const names = ["SHODAN_API_KEY", "HIBP_API_KEY", "GREYNOISE_API_KEY", "NVD_API_KEY", "FX1_INTELLIGENCE_OPERATOR_KEY"]
  const prior = Object.fromEntries(names.map((name) => [name, process.env[name]]))
  for (const name of names) delete process.env[name]
  t.after(() => {
    for (const name of names) {
      if (prior[name] === undefined) delete process.env[name]
      else process.env[name] = prior[name]
    }
  })
  const op = "test-operator-credential-with-more-than-32-characters"
  const url = "https://app.example/api/intelligence"
  const get = (cookie = "") => GET(new Request(url, { headers: { cookie } }))
  const post = (body, headers = {}) => POST(new Request(url, {
    method: "POST", body: JSON.stringify(body), headers: { "x-fx1-request": "1", ...headers },
  }))
  assert.deepEqual(await get().json(), { session: "unconfigured" })
  process.env.FX1_INTELLIGENCE_OPERATOR_KEY = op
  assert.deepEqual(await get().json(), { session: "locked" })
  assert.equal((await post({ action: "check", provider: "shodan" })).status, 401)
  assert.equal((await post({ action: "sign-in", operatorKey: op }, { "sec-fetch-site": "cross-site" })).status, 403)
  assert.equal((await post({ action: "sign-in", operatorKey: "wrong" })).status, 401)
  const auth = await post({ action: "sign-in", operatorKey: op })
  assert.equal(auth.status, 200)
  const setCookie = auth.headers.get("set-cookie")
  assert.match(setCookie, /HttpOnly; Secure; SameSite=Strict/)
  assert.equal((await auth.json()).providers.filter((p) => p.connection === "needs_configuration").length, 4)
  const [cookie] = setCookie.split(";")
  assert.deepEqual(await get(cookie.replace(/\.[^.]+$/, "." + "A".repeat(43))).json(), { session: "locked" })
  assert.equal((await post({ action: "lookup", provider: "hibp", target: "example.com" }, { cookie })).status, 400)
  assert.equal((await post({ action: "lookup", provider: "shodan", target: "10.0.0.0/24", authorized: true }, { cookie })).status, 400)
  assert.equal((await post({ action: "check", provider: "shodan" }, { cookie })).status, 503)
  assert.match((await post({ action: "sign-out" }, { cookie })).headers.get("set-cookie"), /Max-Age=0/)
  process.env.FX1_INTELLIGENCE_OPERATOR_KEY = op + "-rotated"
  assert.deepEqual(await get(cookie).json(), { session: "locked" })
})

test("authenticated lookup returns and archives evidence from a mocked upstream", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "fx1-route-"))
  const previousFetch = globalThis.fetch
  const settings = {
    FX1_INTELLIGENCE_OPERATOR_KEY: "test-operator-key-of-sufficient-length",
    FX1_INTELLIGENCE_DATA_DIR: directory,
    GREYNOISE_API_KEY: key,
  }
  const backup = Object.fromEntries(Object.keys(settings).map((name) => [name, process.env[name]]))
  Object.assign(process.env, settings)
  t.after(async () => {
    for (const [name, value] of Object.entries(backup)) {
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    }
    await rm(directory, { recursive: true, force: true })
  })
  let post
  try {
    globalThis.fetch = async (input, init) => {
      assert.equal(String(input), `https://api.greynoise.io/v3/community/${target}`)
      assert.equal(init.headers.key, key)
      return ok({ ip: target, noise: true, riot: false, classification: "benign", account: key })
    }
    ;({ POST: post } = await import("../app/api/intelligence/route.ts?mocked"))
  } finally {
    globalThis.fetch = previousFetch
  }
  const send = (body, cookie = "") => post(new Request("https://app.example/api/intelligence", {
    method: "POST", body: JSON.stringify(body), headers: { "x-fx1-request": "1", cookie },
  }))
  const auth = await send({ action: "sign-in", operatorKey: settings.FX1_INTELLIGENCE_OPERATOR_KEY })
  const cookie = auth.headers.get("set-cookie").split(";")[0]
  const result = await send({ action: "lookup", provider: "greynoise", target, authorized: true }, cookie)
  assert.equal(result.status, 200)
  assert.equal(result.headers.get("cache-control"), "no-store")
  const body = await result.json()
  assert.equal(body.storage, "saved")
  assert.equal(body.provider.id, "greynoise")
  assert.ok(body.evidence.facts.some(({ label, value }) => label === "Internet scanner observation" && value === "Observed"))
  const [record] = await readdir(directory)
  const archive = await readFile(join(directory, record), "utf8")
  assert.deepEqual(JSON.parse(archive).evidence, body.evidence)
  assert.doesNotMatch(archive + JSON.stringify(body), /mock-provider-key|operator-key-of-sufficient-length/)
})
