import type { RadioApprovalScope } from "./contracts.ts"

export interface RadioLease {
  readonly id: string
  readonly approvalId: string
  readonly scope: RadioApprovalScope
  readonly startsAt: number
  /** No later than approval, grant, or session expiry, or startsAt + durationMs. */
  readonly expiresAt: number
  readonly state: "active" | "cancelled" | "revoked" | "completed"
}

export interface RadioWorkUnit {
  /** Strictly increasing per lease; a successful reservation cannot be replayed. */
  readonly sequence: number
  readonly bytes: number
  readonly items: number
}

export interface RadioLeaseStore {
  /**
   * Atomically create at most one lease per consumed approval. Require an exact
   * scope match and fresh trusted session, grant, target and hardware bindings.
   * Missing state, revocation or failed audit must prevent lease creation.
   */
  issue(approvalId: string, scope: RadioApprovalScope): Promise<RadioLease | null>

  /**
   * Read and update current durable state in one transaction with cancellation
   * and revocation. Check exact scope, current session, grant, target and any
   * hardware binding, trusted clock, expiry, sequence and cumulative budgets.
   * Record a successful reservation and its audit event atomically. Unknown
   * state denies. A reservation is only for this unit, not a reusable permit.
   */
  reserveUnit(leaseId: string, scope: RadioApprovalScope, unit: RadioWorkUnit): Promise<boolean>

  /**
   * Trusted internal lifecycle call only. Atomically mark a matching active
   * lease terminal and persist the audit. Idempotent for the same cancellation;
   * never restore a terminal lease. Success confirms persistence, not worker stop.
   */
  cancel(leaseId: string, scope: RadioApprovalScope): Promise<boolean>

  /**
   * Persist revocation and invalidate linked approvals and leases. Retain
   * the revocation even if no lease has been issued. Serialize against issue
   * and reserveUnit; no reopening via replay or restart.
   */
  revokeApproval(approvalId: string, scope: RadioApprovalScope): Promise<boolean>
}

/** Internal checkpoint for a trusted caller. No default store or work dispatcher. */
export async function reserveRadioWork(
  store: RadioLeaseStore | undefined, lease: RadioLease, unit: RadioWorkUnit,
): Promise<boolean> {
  if (!store || lease.state !== "active" ||
      !Number.isSafeInteger(unit.sequence) || unit.sequence < 1 ||
      !Number.isSafeInteger(unit.bytes) || unit.bytes < 0 || unit.bytes > lease.scope.limits.maxBytes ||
      !Number.isSafeInteger(unit.items) || unit.items < 1 || unit.items > lease.scope.limits.maxItems) return false
  try {
    return await store.reserveUnit(lease.id, lease.scope, unit) === true
  } catch {
    return false
  }
}
