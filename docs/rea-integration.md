<!-- coderabbit-ai-generated:v1 -->

# REA integration preparation

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:0490ce80a521dc8811c1613e4976585a5f8f4ecf0266f866dc5bac7272f88ea9 -->

Open **REA Integration** from the Command Center for the current readiness state. The owner’s diagnostic identifies `rea-agents` 6.10.1 on Termux and reports `unsupported_host` for `android arm`. CLI installation does not establish analysis engine availability. The dashboard remains offline. See the [Android acceptance evidence](rea-android-bridge.md#android-acceptance-evidence).

<!-- /coderabbit-ai-generated:v1 -->

## Offline contract

The adapter defines health (installation, version, connection, last check), capability and task history reads, submission, status, cancellation, and structured result interfaces. The shipped adapter returns `execution_disabled` for all task methods. The dashboard uses it explicitly. There is no execution route, transport, shell runner, credential store, or task persistence. No upstream timestamp is generated just for reading the readiness page.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:35dd0d7f8436f157c05181e1071a050422e9ed0e8a20629df6c958a9d992c0f7 -->

The AI handoff validates the finding identifier, revision, confidence and timestamps, and requires a current server-loaded approval for that exact revision. The projection carries a stamped source reference and excludes raw output, commands, account identifiers, prose, and credentials. It does not call a model or write to memory. See the [Android bridge compatibility design](rea-android-bridge.md) for the proposed worker protocol and Android prerequisites.

<!-- /coderabbit-ai-generated:v1 -->

## Host checks for when a device is available

| Environment | Read-only checks |
| --- | --- |
| Windows PowerShell | `[System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture`, `Get-Command rea -CommandType Application -ErrorAction SilentlyContinue` |
| Kali Linux or Kali in WSL | `uname -sm`, `command -v rea`; on the Windows host, `wsl --list --verbose` identifies installed distributions |
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:cf19e3773cfd13df1ac3d570dc713f03efa8b74b4be09bdb78a428389792da8f -->

| Android Termux | `getprop ro.product.cpu.abi`, `command -v rea`. Development and administration only; the owner diagnostic classifies this host as unsupported for REA analysis. |

These checks identify architecture and executable presence. A future remote worker requires an independently verified supported host, release provenance, analysis engine availability and a verified protocol.

<!-- /coderabbit-ai-generated:v1 -->

A future runtime attachment requires a verified protocol and a private authenticated boundary. Require operator authorization before accepting task records or exposing real history. Only supported evidence review capabilities should enter the adapter; keep arbitrary commands outside the contract.

## Local validation

`corepack pnpm test` exercises disabled task methods, mocked health responses, and the approval projection. The readiness page can also be verified in Preview without a local REA runtime.
