<!-- coderabbit-ai-generated:v1 -->

# Heart: security, identity and governance

Heart is a server boundary for the future Intelligence Center. The shipped read-only `GET /api/admin/heart` returns `503 {"status":"needs_configuration"}`. It does not create an administrator session, expose private data or accept a test identity. Synthetic sessions exist only in the tests.

## Authorization contract

- `lib/heart/supabase.ts` accepts a bearer token only. It does not read the shared operator cookie, browser-supplied user headers or JWT claims directly. Its trusted server integration must verify token signature and time claims for the pinned Supabase project, use the same token in the authoritative [Auth user lookup](https://supabase.com/docs/reference/javascript/auth-getuser), and supply a current revocation decision. Match the signed subject to the Auth user and the issuing project to the pinned issuer. See [Supabase JWTs](https://supabase.com/docs/guides/auth/jwts) and [session behavior](https://supabase.com/docs/guides/auth/sessions). This milestone neither provisions nor connects that integration.
- `lib/heart/policy.ts` requires the intended verified email, immutable pinned issuer and subject, a current active session, the current active `SUPER_ADMIN` grant for the same principal, and explicit permission for the exact operation. Roles and permissions come from the trusted server store. A denied result is public only as a coarse HTTP status. Unexpected dependency errors deny the request. Protected responses are private and not cached.
- <!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:dbe441fe81b6f649baa019292120151921070ab4c12ee165f42c9f3404b61d34 -->

The guard requires POST and the configured HTTPS origin for consequential actions, plus an unexpired, operation-specific approval bound to principal, session and device where applicable.

<!-- /coderabbit-ai-generated:v1 --> An approval store must compare and consume atomically, including expiry and revocation, across concurrent workers. The in-memory implementation in tests is process-local; it is not a deployment store. Heart does not issue approvals, revoke devices or execute emergency stop. Before a mutation is enabled, verify authorization and the effect against current state and define atomicity, idempotency, and failure recovery for the action.
- The audit port receives a decision and reason, timestamp, event ID and (after identity verification) principal key. It never receives tokens, email, session or approval IDs. If the audit sink fails, the guard does not grant access. An already consumed approval is not restored after an audit failure. Production persistence and retention are separate prerequisites.
- Device registration and camera/microphone consent types define boundaries for later work. No device enrollment, capture API, or media path is enabled. The application's deny camera/microphone header is unchanged. Legacy threat intelligence, evidence review, REA and JSON import/export retain their existing contracts.

## Before live use

1. Verify the intended Supabase project and the confirmed account `fxcrypto1invest@gmail.com`. Securely bind that account's immutable issuer and subject and explicitly provision an active grant in a trusted backend store. There is no automatic role assignment and no development bypass.
2. Wire the server verifier, active-session check, role lookup and private audit store. Configure a canonical HTTPS admin origin. Before enabling mutations, provide the approved durable approval store and a reviewed operation handler. Use isolated credentials and deadline-bound calls. Do not add privileged credentials to browser bundles or committed files.
3. Validate real signatures, expired and revoked sessions and member denial against the approved identity system before enabling the route. The integration, persistence and approval stores are not verified on any live system here. No staging or production database has been accessed and no migration is part of this milestone.

## Local checks

```sh
corepack pnpm install --frozen-lockfile
corepack pnpm test
corepack pnpm exec tsc --noEmit
corepack pnpm build
```

No new dependency or environment variable is required for local synthetic tests. The selected baseline remains `c9487843e075a5d134a94963a3f2fcdcaadaec19`; wallet-rescue commit `939c50fddcdf13c148167c39b71ef3f841bbfebd` is unavailable and no wallet functionality is assumed or recreated.
