import { z } from "zod"
import { operationSchema, principalKeySchema, type Consent, type DeviceRegistration, type PrincipalKey } from "../heart/contracts.ts"
import type { Decision, HeartAuthorizer } from "../heart/policy.ts"
import { id } from "../mind/evidence.ts"

const epoch = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER)
export const cameraTargetSchema = z.strictObject({
  platform: z.enum(["android_native", "windows_native", "private_cctv"]),
  deviceId: id,
  cameraRef: id,
})
export type CameraTarget = z.infer<typeof cameraTargetSchema>

const leaseSchema = z.strictObject({
  target: cameraTargetSchema, principal: principalKeySchema, sessionId: id,
  issuedAt: epoch, expiresAt: epoch, state: z.enum(["active", "revoked"]),
}).refine((lease) => lease.expiresAt > lease.issuedAt && lease.expiresAt - lease.issuedAt <= 30_000)
export type CaptureLease = z.infer<typeof leaseSchema>

const deviceSchema = z.strictObject({
  id, owner: principalKeySchema, state: z.enum(["pending", "active", "revoked"]),
})
const consentSchema = z.strictObject({
  principal: principalKeySchema, sessionId: id, deviceId: id, capability: z.enum(["camera", "microphone"]),
  state: z.enum(["granted", "withdrawn"]), expiresAt: epoch,
})
interface CameraBoundaryInput {
  /** Trusted Heart and device snapshots; do not construct from a client body. */
  readonly device?: DeviceRegistration
  readonly lease?: CaptureLease
  readonly consent?: Consent
}

type BlockReason = "stopped" | "invalid_target" | "authorization_required" | "revoked" | "expired" |
  "scope_mismatch" | "consent_required" | "capture_unconfigured"
type Blocked = { readonly allowed: false; readonly reason: BlockReason }

const block = (reason: BlockReason): Blocked => ({ allowed: false, reason })
const samePrincipal = (left: PrincipalKey, right: PrincipalKey) => left.issuer === right.issuer && left.subject === right.subject

/** Milestone interlock: a future runner must separately implement capture.
 * stop() is synchronous and terminal for this instance, even if an old lease is replayed.
 */
export function createCaptureInterlock(targetInput: unknown, clock: () => number = Date.now) {
  const target = cameraTargetSchema.safeParse(targetInput)
  let stopped = false
  let revoked = false
  return {
    stop(): void { stopped = true },
    evaluate(state: CameraBoundaryInput = {}): Blocked {
      if (stopped) return block("stopped")
      if (revoked) return block("revoked")
      if (!target.success) return block("invalid_target")
      const device = deviceSchema.safeParse(state.device)
      const lease = leaseSchema.safeParse(state.lease)
      if (!device.success || !lease.success) return block("authorization_required")
      if (device.data.id !== target.data.deviceId || !samePrincipal(device.data.owner, lease.data.principal) ||
          lease.data.target.deviceId !== target.data.deviceId || lease.data.target.platform !== target.data.platform ||
          lease.data.target.cameraRef !== target.data.cameraRef) return block("scope_mismatch")
      if (device.data.state === "revoked" || lease.data.state === "revoked") {
        revoked = true
        return block("revoked")
      }
      if (device.data.state !== "active") return block("authorization_required")
      const now = clock()
      if (!epoch.safeParse(now).success || now < lease.data.issuedAt || now >= lease.data.expiresAt) return block("expired")
      const consent = consentSchema.safeParse(state.consent)
      if (!consent.success || consent.data.capability !== "camera" || consent.data.state !== "granted" ||
          consent.data.deviceId !== target.data.deviceId || consent.data.sessionId !== lease.data.sessionId ||
          !samePrincipal(consent.data.principal, lease.data.principal) || now >= consent.data.expiresAt) {
        return block("consent_required")
      }
      return block("capture_unconfigured")
    },
  }
}

/** A future private native process returns opaque asset references; no public stream contract. */
export interface PrivateCameraAgent {
  readonly platform: CameraTarget["platform"]
  captureOne(authorization: { readonly lease: CaptureLease; readonly consent: Consent }, signal: AbortSignal): Promise<
    { readonly status: "captured"; readonly artifactRef: string } | { readonly status: "blocked" | "failed" }
  >
  stop(): void
}

/** The only safe status view in this milestone: no locators, credentials or device identifiers. */
export function cameraReadiness(): { readonly state: "disabled" } {
  return { state: "disabled" }
}

/** No Eyes action is registered in Heart yet. Do not substitute heart.read. */
export async function checkEyesAuthority(request: Request, scope: {
  readonly operation: "analyze_image" | "read_visual" | "capture_frame"
  readonly resourceId: string
}, authorize?: HeartAuthorizer): Promise<Decision> {
  const operation = operationSchema.safeParse({ action: `eyes.${scope.operation}`, resourceId: scope.resourceId })
  if (!operation.success) return { allowed: false, reason: "invalid_operation" }
  if (!authorize) return { allowed: false, reason: "unavailable" }
  try {
    return await authorize(request, operation.data)
  } catch {
    return { allowed: false, reason: "unavailable" }
  }
}
