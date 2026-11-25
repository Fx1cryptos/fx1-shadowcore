<!-- coderabbit-ai-generated:v1 -->

# Assessment evidence review

Open **Pentest Tools Center** from the Command Center. Sign in through API Integration Settings using the existing operator session. The review service imports metadata for an assessment performed elsewhere and exports a JSON review report. It does not fetch evidence references, persist files, call AI, or run tools.

Upload a UTF-8 JSON object (at most 64 KiB) with an `assessmentId` UUID, an `authorizationRef` UUID pointing to your external approval, a `tool` label from the displayed list, and an `observations` array. Each observation needs `title`, a unique `evidenceRef` UUID, `observedAt` as a UTC ISO timestamp, and `reportedSeverity` (informational, low, moderate, high, or critical); `remediation` is optional. The form separately asks you to confirm authorization. The authorization reference is recorded as supplied; it is not an independently verified scope approval. Do not upload raw command output or secrets.

The report labels all evidence imported and unverified. Severity and remediation are attributed to the importer. Clear the review or leave the page to remove it from the workspace; download a copy before leaving if you need it. The report is not a worker attestation. No worker, tool availability, task lifecycle, or persistence is enabled. Android remains an unsupported REA analysis host.
