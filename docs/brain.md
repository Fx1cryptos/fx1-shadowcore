<!-- coderabbit-ai-generated:v1 -->

# Brain: advisory reasoning and provider contracts

Brain is a server-side library. No Brain API, UI entry point, live provider transport, credential loader, crawler, scanner, action dispatcher, or durable sink is installed. Heart and Mind are untouched. The local checkpoint is `9b6eb6a55d9c41b37b21c8625e79d34c9782349d`. The wallet-rescue revision remains unavailable and is not represented in this implementation.

## Orchestration and evidence boundaries

1. Strictly validate a typed request with a bounded evidence selector. There is no prompt, shell command, endpoint, credential, role, tool, raw evidence or scheduling field. Unknown keys are rejected.
2. The production-facing composition checks the exact requested contract against Heart before accessing Mind. Heart currently has no `brain.reason` operation; every otherwise valid request on that entry point is denied, including for holders of `heart.read`. There is no legacy-cookie fallback or implicit grant. The synthetic factory is a separate, local test interface and must not be used in a route.
3. Both compositions use the existing Mind reader. Only approved, active and integrity-checked **public** metadata is eligible here; Mind filters revoked, expired, inconsistent and privacy-ineligible bundles. Brain narrows to the requested evidence and its required lineage and corroboration, records the review and memory revision IDs, and refuses conflicting snapshots of the same evidence. Neither private content nor raw artifact bytes are requested. Evidence expiry is checked again before delivery.
4. The deterministic engine preserves Mind's classification, factual verification and declared contradictions. Missing counterparts are identified as missing; they are not treated as retrieved or independently cited. Patterns are groups of retrieved evidence by source or category. The result doesn't infer root cause, estimate severity or generate hypotheses from metadata alone. Confidence describes evidence strength, latest observation time, recorded corroboration, contradictions and gaps. Source reliability and freshness remain unassessed unless a future approved consumer measures them.
5. A required caller-supplied audit sink records the run ID, normalized selector, exact projected evidence, findings, gaps, recommendation ordering and sanitized attempt metadata. Denials record only the run ID, time and a reason, never the rejected payload or provider exception. A sink failure withholds the result. An audit event is not proof that a caller received the result. Tests supply only an in-memory sink; real access requires approved retention, storage, scope and actor binding through Heart.

| Request mode | Additional input | Mode output |
| --- | --- | --- |
| Evidence analysis | None | Count reviewed, classified and cited metadata findings |
| Technical research | Registered topic label | Topic and explicit no-live-research gap |
| Security analysis | None | Defensive review, no scan, severity unassessed |
| Pattern detection | Group by source or category | Repeated groups and their evidence IDs |
| Contradiction analysis | None | Unresolved declared links and missing counterpart status |
| Root cause | None | Cause undetermined, reviewed evidence IDs and missing information |
| Risk assessment | None | Severity unassessed, evidence IDs and limitations |
| Recommendations | Verification, conflicts, or controls goal | Coded, cited recommendations for human review |
| Intelligence summary | None | Counts and structured findings, confidence, gaps and audit metadata |

## Providers and prompt injection boundaries

Gemini, OpenAI, Anthropic Claude and Ollama are named adapters over a common contract. A server-composed synthetic fixture may supply a model label and timeout in milliseconds and set a unique attempt order. There are no hardcoded production model IDs, env files, SDKs, provider URLs or API key fields. The default is deterministic offline. When configured, fixtures can receive only a mode and opaque aliases such as `e1`. Requests and responses have strict runtime schemas. A fixture may select the order of an existing recommendation using eligible citations, but cannot add raw prose, facts, roles, operations, citations, actions or provider metadata. Unavailable adapters, timeouts, failures and invalid responses fall through to the next fixture or offline. Cancellation is cooperative for in-process fixtures; it is not a hosting or isolation mechanism.

Health distinguishes unconfigured, configured and unavailable. The contract reserves verified for future separately authorized, independently verified connections. Every connection reports `not_verified` in this milestone; fixture results do not establish connectivity. A future real adapter requires approval, verification of the current provider's model catalog and output features, isolated server-only secret storage, bounded time and usage, and a separately approved egress architecture. Mind denies external transfer now for **every** classification. The fixture protocol is in-process and is never a network transport.

There is no free-form production model prompt. This boundary resists instruction injection by excluding text and tools and restricting output; it does not certify a future prompt or prove that a matching citation supports an arbitrary claim. Do not add free-form content, model-authored verification, automatic policy changes, or consequential operations without their own review. Brain cannot write Mind, modify Heart, administer accounts, scan, execute commands, operate hardware or initiate a transfer.

## Research and report boundaries

`ApprovedResearchCatalog` is a future read-only capability that resolves opaque, approved document references. Public metadata is separate from Mind evidence, with origin, observed/publication dates where known, retrieval time, limitations and an explicit unverified status. Schema validation does not authorize or authenticate an origin. This milestone does not populate the catalog, dereference URLs, or use AI output as source evidence.

The report builder requires an explicit ID, UTC half-open window, and generation time. It accepts only in-process results with successful audit receipts, preserves each snapshot, and labels the report pending human review. It separates verified developments, patterns, conflict, uncertainty, risks and recommendations. Optional public catalog references stay unverified and cannot become findings. An audit snapshot is in-memory in this milestone; a durable/reloaded report will need a separate integrity and retention design. To report every 72 hours later, use an approved private scheduler with durable window IDs, claims, checkpoint recovery, idempotency, retention, and separate states for availability and acknowledgement. No scheduling, email, notifications or report persistence is included.

## Verification

Run `corepack pnpm test`, `corepack pnpm exec tsc --noEmit` and `NEXT_TELEMETRY_DISABLED=1 corepack pnpm build`. No new dependencies or real credentials are needed. All Brain tests use synthetic data, including the provider, clock, catalog metadata, audit and Mind repository fixtures. No live services or hardware are required.
