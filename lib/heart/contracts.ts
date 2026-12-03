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

export const radioPermissions = {
  "wifi.inventory": "WIFI_INVENTORY",
  "wifi.discovery": "WIFI_DISCOVERY",
  "wifi.offline_import": "WIFI_OFFLINE_IMPORT",
  "wifi.analysis": "WIFI_ANALYSIS",
  "wifi.report_access": "WIFI_REPORT_ACCESS",
  "bluetooth.inventory": "BLUETOOTH_INVENTORY",
  "bluetooth.discovery": "BLUETOOTH_DISCOVERY",
  "bluetooth.offline_import": "BLUETOOTH_OFFLINE_IMPORT",
  "bluetooth.analysis": "BLUETOOTH_ANALYSIS",
  "bluetooth.report_access": "BLUETOOTH_REPORT_ACCESS",
} as const

export const permissionSchema = z.enum(["HEART_READ", "DEVICE_REVOKE", "SYSTEM_STOP", ...Object.values(radioPermissions)])
export const expirySchema = z.number().int().positive().max(Number.MAX_SAFE_INTEGER)
export const roleSchema = z.enum(["MEMBER", "SUPER_ADMIN"])
export const roleGrantSchema = principalKeySchema.extend({
  role: roleSchema,
  state: z.enum(["active", "revoked"]),
  permissions: z.array(permissionSchema).max(permissionSchema.options.length),
  expiresAt: expirySchema.optional(),
  sessionId: z.uuid().optional(), // Required and matched for radio grants.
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

const radioBase = {
  approvalId: z.uuid(),
  targetRef: z.uuid(),
  expiresAt: expirySchema,
  limits: z.strictObject({
    durationMs: z.number().int().min(1).max(300_000),
    maxBytes: z.number().int().min(1).max(16 * 1024 * 1024),
    maxItems: z.number().int().min(1).max(1000),
  }),
}
const radioInventory = z.strictObject({
  ...radioBase,
  action: z.literal(["wifi.inventory", "wifi.discovery", "bluetooth.inventory", "bluetooth.discovery"]),
  workerId: z.uuid(),
  adapterId: z.uuid(),
})
const radioArtifact = z.strictObject({
  ...radioBase,
  action: z.literal(["wifi.offline_import", "wifi.analysis", "bluetooth.offline_import", "bluetooth.analysis"]),
  artifactId: z.uuid(),
  sha256: z.string().regex(/^[a-f0-9]{64}$/),
})
const radioReport = z.strictObject({
  ...radioBase,
  action: z.literal(["wifi.report_access", "bluetooth.report_access"]),
  reportId: z.uuid(),
})
export const radioOperationSchema = z.discriminatedUnion("action", [radioInventory, radioArtifact, radioReport])
export type RadioOperation = z.infer<typeof radioOperationSchema>

export const operationSchema = z.discriminatedUnion("action", [
  z.strictObject({ action: z.literal("heart.read") }),
  z.strictObject({ action: z.literal("device.revoke"), deviceId: z.uuid(), approvalId: z.uuid() }),
  z.strictObject({ action: z.literal("system.stop"), approvalId: z.uuid() }),
  radioOperationSchema,
])
export type Operation = z.infer<typeof operationSchema>

type WithoutApproval<T> = T extends RadioOperation ? Omit<T, "approvalId"> : never
export type RadioApprovalScope = Readonly<PrincipalKey & { sessionId: string } & WithoutApproval<RadioOperation>>

export type ApprovalScope = RadioApprovalScope | Readonly<PrincipalKey & { sessionId: string } & (
  { action: "device.revoke"; deviceId: string } | { action: "system.stop" }
)>

export interface ApprovalStore {
  /**
   * Atomically check existence, exact scope, being unexpired and neither revoked
   * nor consumed, then consume. Evaluate expiry at the atomic write using the
   * store's trusted clock. No read-then-write implementation. For radio requests,
   * compare all fields including nested limits, verify current target authorization
   * and worker/adapter binding where supplied, and durably retain the consumed scope.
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
  "admin_required" | "revoked_grant" | "expired_grant" | "missing_permission" | "invalid_origin" |
  "approval_required" | "expired_approval" | "unavailable"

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
