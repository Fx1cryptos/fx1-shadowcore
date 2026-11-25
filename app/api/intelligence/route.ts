import { z } from "zod"
import { boundedJson } from "../../../lib/intelligence/http.ts"
import { authorized, clearSessionCookie, createSessionCookie, matchesOperatorKey, operatorKey } from "../../../lib/intelligence/session.ts"
import { createIntelligenceService } from "../../../lib/intelligence/service.ts"
import { saveRecord } from "../../../lib/intelligence/storage.ts"
import type { Connection } from "../../../lib/intelligence/catalog.ts"

export const runtime = "nodejs"

const service = createIntelligenceService()
const provider = z.enum(["shodan", "hibp", "greynoise", "nvd"])
const schema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("sign-in"), operatorKey: z.string().min(1).max(512) }),
  z.object({ action: z.literal("sign-out") }),
  z.object({ action: z.literal("check"), provider }),
  z.object({ action: z.literal("lookup"), provider, target: z.string().trim().min(1).max(253), authorized: z.literal(true) }),
])

let failedLogins = 0
let loginWindowEnd = 0

function json(body: unknown, status = 200, headers?: Record<string, string>) {
  return Response.json(body, { status, headers: { "cache-control": "no-store", ...headers } })
}

export function GET(request: Request) {
  const key = operatorKey()
  if (!key) return json({ session: "unconfigured" })
  if (!authorized(request, key)) return json({ session: "locked" })
  return json({ session: "authorized", providers: service.statuses() })
}

function errorStatus(connection: Connection) {
  switch (connection) {
    case "needs_configuration": return 503
    case "authentication_failed": case "access_denied": return 424
    case "rate_limited": return 429
    case "timeout": return 504
    default: return 502
  }
}

const retryHeader = (seconds?: number) => seconds ? { "retry-after": String(seconds) } : undefined

export async function POST(request: Request) {
  if (request.headers.get("x-fx1-request") !== "1" ||
      ![null, "same-origin", "none"].includes(request.headers.get("sec-fetch-site"))) {
    return json({ error: "Cross-origin requests are not supported." }, 403)
  }
  const key = operatorKey()
  if (!key) return json({ error: "Set FX1_INTELLIGENCE_OPERATOR_KEY on the server before using this workspace." }, 503)

  const signedIn = authorized(request, key)
  const parsed = schema.safeParse(await boundedJson(request.body, 4096).catch(() => null))
  if (!parsed.success) return json({ error: "Supply a valid request. Lookups require scope confirmation." }, 400)
  const body = parsed.data

  if (body.action === "sign-in") {
    const now = Date.now()
    if (now >= loginWindowEnd) {
      loginWindowEnd = now + 60_000
      failedLogins = 0
    }
    if (failedLogins >= 5) return json({ error: "Too many sign-in attempts. Wait before retrying." }, 429,
      retryHeader(Math.ceil((loginWindowEnd - now) / 1000)))
    if (!matchesOperatorKey(body.operatorKey, key)) {
      failedLogins++
      return json({ error: "Invalid operator key." }, 401)
    }
    failedLogins = 0
    return json({ session: "authorized", providers: service.statuses() }, 200, { "set-cookie": createSessionCookie(key) })
  }

  if (!signedIn) return json({ error: "Sign in to the intelligence workspace." }, 401)
  if (body.action === "sign-out") return json({ session: "locked" }, 200, { "set-cookie": clearSessionCookie() })
  if (body.action === "check") {
    const { status, attempted, failure } = await service.check(body.provider)
    const storage = attempted ? await saveRecord({ kind: "check", provider: status }) : undefined
    return failure ? json({ provider: status, storage, error: failure.message }, errorStatus(failure.connection), retryHeader(failure.retryAfterSeconds))
      : json({ provider: status, storage })
  }

  const result = await service.lookup(body.provider, body.target)
  if ("invalid" in result) return json({ error: "The target does not match the required format." }, 400)
  if ("failure" in result) {
    const { failure } = result
    return json({ error: failure.message, provider: service.status(body.provider) }, errorStatus(failure.connection), retryHeader(failure.retryAfterSeconds))
  }
  const storage = await saveRecord({ kind: "evidence", evidence: result.value })
  return json({ evidence: result.value, provider: service.status(body.provider), storage })
}
