<!-- coderabbit-ai-generated:v1 -->

# Heart authorization for Wi-Fi and Bluetooth

Heart recognizes separate inventory, discovery, offline import, analysis and report access operations for Wi-Fi and Bluetooth. These are authorization contracts only. No API endpoint, worker, discovery implementation, hardware access or data transfer is wired. The Heart status endpoint remains unconfigured.

## Approval boundary

The existing guard requires a verified administrator, the exact permission, a current grant with an explicit expiry for radio operations, and a one-use approval. Existing Heart operations remain compatible with grants that omit expiry; if expiry is supplied, it is enforced. The existing POST and canonical HTTPS origin policy also applies to these approvals.

Every approval must bind the authenticated issuer, subject and session to one action, opaque target reference, expiry and exact resource limits. Inventory and discovery additionally bind worker and adapter IDs; offline import and analysis bind an artifact ID and SHA-256 digest; report access binds a report ID. IDs are scope references, not evidence of ownership. The trusted store must check the live target and hardware authorization and compare the full scope atomically. No path, shell command, capture payload or credential is accepted by these operations.

The guard's allowed decision is an admission check. It is not a lease or dispatch permit. A consumed approval alone does not prove admission succeeded, since later audit or expiry checks may deny access. Never issue a lease after a denied guard decision. Do not log secret material or full operation payloads.

## Durable lease boundary

The future store must atomically issue at most one lease per successfully admitted approval, independently recheck current state, and record issuance and its audit event in the same transaction. A lease expires by the earliest approval, grant or session expiry, or its approved duration. Each work unit requires an atomic reservation against the current lease, scope, authorization, unused sequence, trusted time, and remaining cumulative byte and item budgets.

Cancellation is terminal and idempotent for the matching lease. Revocation must invalidate both unused approvals and existing leases, and be serialized with issuance and new reservations so that stale copies or restarts cannot reopen work. Current session, role, target and applicable worker/adapter state must be checked again when reserving a unit. Unknown state and inability to persist an audit event deny new work. An already reserved unit needs a separate bounded execution and stop mechanism; cancellation persistence cannot confirm that an external process has stopped.

Before integration, configure trusted identity, grant, approval, lease and audit stores. Test atomicity across processes, revocation races, restart behavior, resource enforcement and stop acknowledgment against the real stores and execution boundary. The Phase 2 tests use in-memory stand-ins and do not establish durable cross-process behavior.
