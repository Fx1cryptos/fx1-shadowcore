<!-- coderabbit-ai-generated:v1 -->

# Android REA bridge compatibility

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:59f9e8516159373c289a99f0419ac99c14ef61dfb2ffed4b7a0694dc5479955b -->

## Android acceptance evidence

The owner ran diagnostics from [REA 6.10.1](https://www.npmjs.com/package/rea-agents/v/6.10.1) in Termux. Registry metadata independently links the `rea-agents` package and version to [morluto/rea](https://github.com/morluto/rea). The device results below come from the owner's diagnostic; ShadowCore has no live worker connection.

| Diagnostic | Result |
| --- | --- |
| CLI | Installed: `rea-agents` 6.10.1 |
| Node runtime | 26.13.1; check passed |
| Host classification | `unsupported_host` |
| Host detail | `android arm` |
| Hopper | `missing_analysis_engine` |
| Ghidra | `missing_analysis_engine` |
| IDA | Not registered |
| JADX | `unsupported_host` |
| Kuna | Not configured |
| REA skill | Identity missing; expected skill version 63 |
| Catalog metadata | 263 MCP tool definitions; 204 CLI command definitions |

**The CLI is installed; this Android Termux host is unsupported for REA analysis execution.** Passing the Node check does not make an analysis engine available. The diagnostic reported no available analysis engine. Catalog totals are counts of definitions, not usable Android tools or worker capabilities. Kali under PRoot was not verified. [PRoot-Distro](https://github.com/termux/proot-distro) supplies a Linux userland without kernel isolation; do not treat it as a workaround for the host result.

## Permitted Android role

Use Android Termux for Git operations, FX1 source maintenance, documentation, offline adapter tests, safe API integration work, and reviewing structured assessment evidence. The Android bridge stays offline and execution disabled. A future enrolled worker would require a supported remote host, independently verified REA and engine availability, and the authenticated boundary below.

<!-- /coderabbit-ai-generated:v1 -->

## Proposed worker boundary

The shipped dashboard still instantiates the offline adapter. The worker protocol is a design and decoder module only: there is no transport, enrollment endpoint, worker process, port, task scheduler, or execution path.

- **Connection.** A future enrolled worker initiates an outbound connection to a fixed private endpoint, authenticated with a separate, revocable device identity over mutual TLS. Bind the authenticated identity to the enrolled worker record before decoding its claims. Never reuse the intelligence operator cookie or provider keys. The matched worker UUID and heartbeat format are not authentication or installation proof.
- **Health and capabilities.** Keep the latest server receipt time and a validated worker report. Show disconnected when the heartbeat expires; treat stale, incompatible, malformed, or unauthenticated reports as unavailable. The proposed v1 heartbeat decoder bounds clock skew to 30 seconds in the future and a report age to two minutes. It keeps machine and userland ABI separate and always marks the payload unverified. Require independent release provenance and an authenticated compatibility check before marking a worker verified. The only proposed capability is `review_approved_evidence`; discovery does not authorize it.
- **Task submission.** A future server authorizes the operator and the exact approved evidence revision before issuing an idempotent job ID bound to the worker. Submit only the allowlisted operation and scoped evidence references. Do not accept commands, arguments, script bodies, user-supplied paths, arbitrary URLs, or security targets. Reauthorize reads and cancellations against job ownership; a worker must never act on an arbitrary task ID.
- **Task lifecycle.** Model queued → running → completed, failed, or cancelled. Restarts and network timeouts are not successful outcomes. Polling can miss intermediate states, but the server should reject regressions and keep terminal states immutable. Cancellation requires a durable request and worker acknowledgment before reporting cancelled; duplicates are idempotent. Reject expired leases and results for stale worker assignments.
- **Limits and audit.** Bound request size before JSON parsing and restrict concurrency, work duration, result size, disk use, and retries. Independently verify which process and resource limits a chosen host can enforce; do not rely on PRoot as isolation, and fail closed if required limits are unavailable. Persist a server-side audit of enrollment, authentication rejection, operator authorization, task and cancellation IDs, status changes, and result receipt, with retention. Exclude raw output, credentials, tokens, and evidence contents from logs.
- **Results.** A result identifies the assigned worker and completed task and contains a bounded list of unique finding UUIDs. It carries no worker-provided approval. A trusted review workflow must supply a separate approved record for the exact finding revision before FX1 AI can use it.

## AI handoff and tests

The AI projection now carries the finding identifier, exact revision, source reference, observation and approval timestamps, explicit approved state, and a numeric confidence on a 0–1 scale. Confidence is part of the revision being approved, not a claim of independent verification. Missing confidence, revoked or absent approval, and mismatched revisions are rejected. Trust the current approval loaded server-side, never one supplied in a worker payload or browser request. No raw output, model call, or memory write is added.

Mock tests cover Termux and Kali-shaped reports, unsupported or stale data, worker/task identity binding, terminal result references, and approval handling. They do not verify any Android device, REA installation, or network connection.
