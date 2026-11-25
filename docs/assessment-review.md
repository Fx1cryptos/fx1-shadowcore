<!-- coderabbit-ai-generated:v1 -->

# Assessment evidence review

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:c85a9ff0806b5a74ec550cdc5820e421d6ad2d3ce5f5f2b11d6f538e9b204261 -->

Open **Pentest Tools Center** from the Command Center. Sign in through API Integration Settings using the existing operator session. The review service imports metadata for an assessment performed elsewhere and exports a JSON review report. It does not fetch evidence references, call AI, or run tools.

<!-- /coderabbit-ai-generated:v1 -->

Upload a UTF-8 JSON object (at most 64 KiB) with an `assessmentId` UUID, an `authorizationRef` UUID pointing to your external approval, a `tool` label from the displayed list, and an `observations` array. Each observation needs `title`, a unique `evidenceRef` UUID, `observedAt` as a UTC ISO timestamp, and `reportedSeverity` (informational, low, moderate, high, or critical); `remediation` is optional. The form separately asks you to confirm authorization. The authorization reference is recorded as supplied; it is not an independently verified scope approval. Do not upload raw command output or secrets.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:3d2b8d717fb908c25cad0d08288220d941696dcdd6fff07a4b446ec1940731bb -->

The report labels all evidence imported and unverified. Severity and remediation are attributed to the importer. Clear the review or leave the page to remove it from the workspace; download a copy before leaving if you need it.

**Optional archive.** If the existing private `FX1_INTELLIGENCE_DATA_DIR` is configured, the operator can explicitly save a normalized copy. A missing directory or failed write does not prevent downloading the report. Use a private directory outside the web root, apply retention and quota controls at the host, and protect backups. The archive is for the existing single trusted operator; it is not a history browser or a multi-user database.

This report is not a worker attestation. No worker, task lifecycle, or tool availability is enabled. Android remains an unsupported REA analysis host.

<!-- /coderabbit-ai-generated:v1 -->
