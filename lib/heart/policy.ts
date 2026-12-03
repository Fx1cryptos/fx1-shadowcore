import { randomUUID } from "node:crypto"
import {
  operationSchema, principalKeySchema, principalSchema, roleGrantSchema,
  type ApprovalScope, type ApprovalStore, type AuditSink, type Denial,
  type GrantStore, type IdentityVerifier, type Operation, type Permission, type PrincipalKey,
} from "./contracts.ts"

const intendedAdmin = "fxcrypto1invest@gmail.com"
const permissions: Readonly<Record<Operation["action"], Permission>> = {
  "heart.read": "HEART_READ",
  "device.revoke": "DEVICE_REVOKE",
  "system.stop": "SYSTEM_STOP",
}

export type Decision = { readonly allowed: true } | { readonly allowed: false; readonly reason: Denial }
export type HeartAuthorizer = (request: Request, operation: Operation) => Promise<Decision>

interface HeartDependencies {
  readonly identity: IdentityVerifier
  readonly grants: GrantStore
  readonly audit: AuditSink
  readonly admin: PrincipalKey
  /** The canonical HTTPS origin, provisioned server-side, for future mutation handlers. */
  readonly adminOrigin: string
  readonly approvals?: ApprovalStore
  readonly now?: () => number
}

function deny(reason: Denial): Decision {
  return { allowed: false, reason }
}

export function createHeartGuard(deps: HeartDependencies): HeartAuthorizer {
  const admin = principalKeySchema.parse(deps.admin)
  const origin = new URL(deps.adminOrigin)
  if (origin.protocol !== "https:" || origin.origin !== deps.adminOrigin) {
    throw new Error("Heart requires a canonical HTTPS admin origin")
  }

  const now = deps.now ?? Date.now
  return async (request, operation) => {
    const parsed = operationSchema.safeParse(operation)
    const op = parsed.success ? parsed.data : undefined
    let actor: PrincipalKey | undefined
    let expiresAt = 0

    async function decide(): Promise<Decision> {
      if (!op || (op.action !== "heart.read" && request.method !== "POST")) return deny("invalid_operation")
      if (op.action !== "heart.read" && request.headers.get("origin") !== origin.origin) {
        return deny("invalid_origin")
      }
      const identity = principalSchema.safeParse(await deps.identity.verify(request))
      if (!identity.success) return deny("invalid_identity")
      const p = identity.data
      if (!(p.expiresAt > now())) return deny("expired_session")
      if (p.sessionState !== "active") return deny("revoked_session")
      expiresAt = p.expiresAt
      actor = { issuer: p.issuer, subject: p.subject }
      if (!p.emailVerified || p.email.toLowerCase() !== intendedAdmin ||
          p.subject !== admin.subject || p.issuer !== admin.issuer) {
        return deny("admin_required")
      }

      const grant = roleGrantSchema.safeParse(await deps.grants.findCurrent(actor))
      if (!grant.success || grant.data.issuer !== actor.issuer || grant.data.subject !== actor.subject) {
        return deny("admin_required")
      }
      if (grant.data.state !== "active") return deny("revoked_grant")
      if (grant.data.role !== "SUPER_ADMIN") return deny("admin_required")
      if (!grant.data.permissions.includes(permissions[op.action])) return deny("missing_permission")
      if (!(p.expiresAt > now())) return deny("expired_session")

      if (op.action !== "heart.read") {
        const binding = { ...actor, sessionId: p.sessionId }
        const scope: ApprovalScope = op.action === "device.revoke"
          ? { ...binding, action: op.action, deviceId: op.deviceId }
          : { ...binding, action: op.action }
        if (!deps.approvals || await deps.approvals.consumeActive(op.approvalId, scope) !== true) {
          return deny("approval_required")
        }
        if (!(p.expiresAt > now())) return deny("expired_session")
      }
      return { allowed: true }
    }

    async function record(decision: Decision) {
      await deps.audit.record({
        id: randomUUID(),
        at: now(),
        ...(actor ? { actor } : {}),
        action: op?.action ?? "unknown",
        decision: decision.allowed ? "allowed" : "denied",
        ...(decision.allowed ? {} : { reason: decision.reason }),
      })
    }

    let decision: Decision
    try {
      decision = await decide()
    } catch {
      decision = deny("unavailable")
    }
    try {
      await record(decision)
      // The recorded decision isn't proof that the caller received a permit.
      if (decision.allowed && !(expiresAt > now())) {
        decision = deny("expired_session")
        await record(decision)
      }
    } catch {
      return deny("unavailable")
    }
    return decision
  }
}
