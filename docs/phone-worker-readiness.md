<!-- coderabbit-ai-generated:v1 -->

# Phone development and worker evidence readiness

The IDE sandbox is Linux x86_64, not the phone. The owner reports Android Termux and Kali, but this task has no device connection and cannot independently classify that Kali environment. The earlier REA diagnostic classified Android ARM as unsupported for analysis. Use the phone for source changes, Git, documentation and offline checks.

## Read-only phone checks

Run these in Termux and then separately in the already available Kali shell. Record which shell produced each line. If a command is absent, report that rather than installing anything to run it.

```sh
uname -srm
getconf LONG_BIT
cat /etc/os-release
command -v node python3 git proot-distro
node --version
python3 --version
df -h .
```

In Termux, also run `getprop ro.product.cpu.abilist` and, if present, `proot-distro list`. Check how the Kali session was launched. A Kali `/etc/os-release` describes its userland; it does not identify the host or prove isolation. Registration indicates a PRoot-managed guest, but absence from that list does not rule out a manually launched PRoot or NetHunter Rootless session. See [PRoot-Distro](https://github.com/termux/proot-distro) and [Kali NetHunter Rootless](https://www.kali.org/docs/nethunter/nethunter-rootless/). Confirm host provenance separately. The current contract classifies Android, PRoot, containers and non-x86_64 as unsupported candidates.

## Six-tool readiness

On an approved native Linux x86_64 candidate only, record OS, architecture, installed runtime versions and available resources. For each tool below, resolve the executable using `command -v`, check its package origin and vendor signature or hash, validate dependencies, and record its documented harmless version output and the check time. Missing executable, failed checks, and verified version are different states. This repo has no worker that collected those results.

| Tool | Name to check | Dependency or provenance check |
| --- | --- | --- |
| Nmap | `nmap` | Distribution package and native dependency report |
| OWASP ZAP | `zap.sh` | Official distribution and supported JVM |
| Nuclei | `nuclei` | Official release manifest and host architecture |
| WhatWeb | `whatweb` | Distribution package, Ruby and package dependencies |
| testssl.sh | `testssl.sh` | Official release, shell and crypto dependencies |
| Sherlock | `sherlock` | Isolated Python environment; see [Sherlock readiness](sherlock-worker.md) |

## Offline worker evidence contract

Protocol 1 defines enrollment candidate metadata (worker ID, platform, certificate fingerprint), tool inventory (one entry per known tool with a reported version only when present), and an evidence receipt (worker identity, approval and scope references, evidence reference, SHA-256 and observation time). No network endpoint or identity enrollment is enabled.

A future evidence-only transport should use a private mutual TLS connection and obtain the peer fingerprint from the authenticated transport, not a request header. A server-side active binding must match the peer and worker ID. Require an active operator approval for the exact worker, scope, evidence reference and digest. The decoder binds metadata; a future receiver must independently hash received bytes and enforce ownership and reject replays. It emits a minimal audit event candidate, not a persisted audit log. A matching digest or reported version never independently verifies a finding or installs a tool.

Job creation, status, cancellation and timeout are unavailable in this increment. No target probing, shell, scheduling, or tool installation path is implemented. Inventory claims and accepted evidence receipts remain unverified.
