import { Buffer } from "node:buffer"
import { z } from "zod"
import { issuerSchema, type IdentityVerifier, type PrincipalKey } from "./contracts.ts"

const verifiedSessionSchema = z.object({
  claims: z.object({
    iss: issuerSchema, sub: z.uuid(), session_id: z.uuid(),
    exp: z.number().int().positive().max(Math.floor(Number.MAX_SAFE_INTEGER / 1000)),
    aud: z.literal("authenticated"),
  }),
  user: z.object({ id: z.uuid(), email: z.email(), email_confirmed_at: z.iso.datetime({ offset: true }).nullable() }),
})

interface SupabaseTrust {
  readonly issuer: string
  /**
   * Implement with a trusted Supabase server SDK for the pinned project.
   * Verify token signature and time claims (including nbf if present), and use
   * the same token for the authoritative Auth user lookup. Never decode an
   * unverified JWT or accept a claims or user object from the browser.
   */
  verifyAccessToken(token: string): Promise<unknown>
  /** Check current session state against a trusted revocation source. */
  isSessionActive(principal: PrincipalKey, sessionId: string): Promise<boolean>
}

export function createSupabaseIdentityVerifier(trust: SupabaseTrust): IdentityVerifier {
  const issuer = issuerSchema.parse(trust.issuer)
  return {
    async verify(request) {
      const header = request.headers.get("authorization") ?? ""
      if (Buffer.byteLength(header) > 8192) return null
      const token = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i.exec(header)?.[1]
      if (!token) return null
      const session = verifiedSessionSchema.safeParse(await trust.verifyAccessToken(token))
      if (!session.success) return null
      const { claims, user } = session.data
      if (claims.iss !== issuer || claims.sub !== user.id) return null
      const key = { issuer, subject: user.id }
      const active = await trust.isSessionActive(key, claims.session_id)
      return {
        ...key,
        sessionId: claims.session_id,
        email: user.email,
        emailVerified: user.email_confirmed_at !== null,
        expiresAt: claims.exp * 1000,
        sessionState: active === true ? "active" : "revoked",
      }
    },
  }
}
