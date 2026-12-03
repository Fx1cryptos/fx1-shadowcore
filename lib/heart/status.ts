import type { HeartAuthorizer } from "./policy.ts"

export function createHeartStatusHandler(authorize?: HeartAuthorizer) {
  return async (request: Request) => {
    const reply = (status: number, body: { status: string }) =>
      Response.json(body, { status, headers: { "cache-control": "private, no-store" } })
    if (!authorize) return reply(503, { status: "needs_configuration" })
    try {
      const result = await authorize(request, { action: "heart.read" })
      if (result.allowed) return reply(200, { status: "authorized" })
      switch (result.reason) {
        case "invalid_identity":
        case "expired_session":
        case "revoked_session":
          return reply(401, { status: "unauthorized" })
        case "unavailable":
          return reply(503, { status: "unavailable" })
        default:
          return reply(403, { status: "forbidden" })
      }
    } catch {
      return reply(503, { status: "unavailable" })
    }
  }
}
