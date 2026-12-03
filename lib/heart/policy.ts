import { randomUUID } from "node:crypto"
import {
  operationSchema, principalKeySchema, principalSchema, radioPermissions, roleGrantSchema,
  type RadioApprovalScope, type ApprovalScope, type ApprovalStore, type AuditSink, type Denial,
  type GrantStore, type IdentityVerifier, type Operation, type Permission, type PrincipalKey,
} from "./contracts.ts"

const intendedAdmin = "fxcrypto1invest@gmail.com"
const permissions: Readonly<Record<Operation["action"], Permission>> = {
  "heart.read": "HEART_READ",
  "device.revoke": "DEVICE_REVOKE",
  "system.stop": "SYSTEM_STOP",
  ...radioPermissions,
}

export type Decision = { readonly allowed: true } | { readonly allowed: false; readonly reason: Denial }
export type HeartAuthorizer = (request: Request, operation: Operation) => Promise<Decision>

export interface HeartDependencies {
  readonly identity: IdentityVerifier
  readonly grants: GrantStore
  readonly audit: AuditSink
  readonly admin: PrincipalKey
  /** The canonical HTTPS origin, provisioned server-side, for future mutation handlers. */
  readonly adminOrigin: string
  readonly approvals?: ApprovalStore
  readonly now?: () => number
}

// Only a final, audited Heart decision can carry the scope into lease issuance.
const admissions = new WeakMap<Decision, { scope: RadioApprovalScope; deadline: number }>()
export function takeRadioAdmission(decision: Decision) {
  const admission = admissions.get(decision)
  admissions.delete(decision)
  return admission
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
    let admittedScope: RadioApprovalScope | undefined
    let expiresAt = 0
    let grantExpiry: number | undefined
    const radioExpiry = op && "expiresAt" in op ? op.expiresAt : undefined

    function checkExpiry(): Denial | undefined {
      const at = now()
      if (!(expiresAt > at)) return "expired_session"
      if (grantExpiry !== undefined && !(grantExpiry > at)) return "expired_grant"
      if (radioExpiry !== undefined && !(radioExpiry > at)) return "expired_approval"
    }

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
      if (!p.emailVerified || p.email.toLowerCase() !== intendedAdmin ||
          p.subject !== admin.subject || p.issuer !== admin.issuer) {
        return deny("admin_required")
      }

      actor = { issuer: admin.issuer, subject: admin.subject }
      const grant = roleGrantSchema.safeParse(await deps.grants.findCurrent(actor))
      if (!grant.success || grant.data.issuer !== actor.issuer || grant.data.subject !== actor.subject) {
        return deny("admin_required")
      }
      if (grant.data.state !== "active") return deny("revoked_grant")
      if (grant.data.role !== "SUPER_ADMIN") return deny("admin_required")
      grantExpiry = grant.data.expiresAt
      if (radioExpiry !== undefined && grantExpiry === undefined) return deny("unavailable")
      if ((radioExpiry !== undefined || grant.data.sessionId !== undefined) && grant.data.sessionId !== p.sessionId) {
        return deny("admin_required")
      }
      if (!grant.data.permissions.includes(permissions[op.action])) return deny("missing_permission")
      const expired = checkExpiry()
      if (expired) return deny(expired)

      if (op.action !== "heart.read") {
        const binding = { ...actor, sessionId: p.sessionId }
        const { approvalId, ...requestedScope } = op
        const scope: ApprovalScope = { ...requestedScope, ...binding }
        if (!deps.approvals || await deps.approvals.consumeActive(approvalId, scope) !== true) {
          return deny("approval_required")
        }
        if ("targetRef" in scope) admittedScope = scope
        const expired = checkExpiry()
        if (expired) return deny(expired)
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
      const expired = decision.allowed ? checkExpiry() : undefined
      if (expired) {
        decision = deny(expired)
        await record(decision)
      }
    } catch {
      return deny("unavailable")
    }
    if (decision.allowed && admittedScope && grantExpiry !== undefined) {
      admissions.set(decision, { scope: admittedScope, deadline: Math.min(grantExpiry, expiresAt, admittedScope.expiresAt) })
    }
    return decision
  }
}
