import { z } from "zod"

export const issuerSchema = z.url({ protocol: /^https$/ })
export const principalKeySchema = z.object({ issuer: issuerSchema, subject: z.uuid() })
export const principalSchema = principalKeySchema.extend({
  sessionId: z.uuid(),
  email: z.email(),
  emailVerified: z.boolean(),
  expiresAt: z.number().int().positive().max(Number.MAX_SAFE_INTEGER), // Unix milliseconds
  sessionState: z.enum(["active", "revoked"]),
})

export const permissionSchema = z.enum(["HEART_READ", "DEVICE_REVOKE", "SYSTEM_STOP"])
export const roleSchema = z.enum(["MEMBER", "SUPER_ADMIN"])
export const roleGrantSchema = principalKeySchema.extend({
  role: roleSchema,
  state: z.enum(["active", "revoked"]),
  permissions: z.array(permissionSchema).max(permissionSchema.options.length),
})

export type PrincipalKey = z.infer<typeof principalKeySchema>
export type AuthenticatedPrincipal = z.infer<typeof principalSchema>
export type Role = z.infer<typeof roleSchema>
export type Permission = z.infer<typeof permissionSchema>
export type RoleGrant = z.infer<typeof roleGrantSchema>

export interface DeviceRegistration {
  readonly id: string
  readonly owner: PrincipalKey
  readonly state: "pending" | "active" | "revoked"
}

export interface Consent {
  readonly principal: PrincipalKey
  readonly sessionId: string
  readonly deviceId: string
  readonly capability: "camera" | "microphone"
  readonly state: "granted" | "withdrawn"
  readonly expiresAt: number
}

export const operationSchema = z.discriminatedUnion("action", [
  z.strictObject({ action: z.literal("heart.read") }),
  z.strictObject({ action: z.literal("device.revoke"), deviceId: z.uuid(), approvalId: z.uuid() }),
  z.strictObject({ action: z.literal("system.stop"), approvalId: z.uuid() }),
])
export type Operation = z.infer<typeof operationSchema>

export type ApprovalScope = Readonly<PrincipalKey & { sessionId: string } & (
  { action: "device.revoke"; deviceId: string } | { action: "system.stop" }
)>

export interface ApprovalStore {
  /**
   * Atomically check existence, exact scope, being unexpired and neither revoked
   * nor consumed, then consume. Evaluate expiry at the atomic write using the
   * store's trusted clock. No read-then-write implementation.
   */
  consumeActive(approvalId: string, scope: ApprovalScope): Promise<boolean>
}

export interface IdentityVerifier {
  /** Server-verified identity and current session state only; null for invalid credentials. */
  verify(request: Request): Promise<AuthenticatedPrincipal | null>
}

export interface GrantStore {
  /** Read the current trusted grant. Never derive this from user metadata. */
  findCurrent(principal: PrincipalKey): Promise<RoleGrant | null>
}

export type Denial = "invalid_operation" | "invalid_identity" | "expired_session" | "revoked_session" |
  "admin_required" | "revoked_grant" | "missing_permission" | "invalid_origin" | "approval_required" | "unavailable"

export type AuditEvent = Readonly<{
  id: string
  at: number
  actor?: PrincipalKey
  action: Operation["action"] | "unknown"
  decision: "allowed" | "denied"
  reason?: Denial
}>

export interface AuditSink {
  record(event: AuditEvent): Promise<void>
}
