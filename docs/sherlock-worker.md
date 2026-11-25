<!-- coderabbit-ai-generated:v1 -->

# Sherlock OSINT readiness

ShadowCore can review one username’s externally collected Sherlock observations at a time. It cannot launch checks or contact source URLs. No worker is enrolled and no Sherlock executable or version has been verified. Android Termux is outside the supported worker profile.

## Linux x86_64 installation preparation

For an approved Linux worker, inspect `/etc/os-release`, run `uname -sm`, and record `python3 --version`. The [official release](https://github.com/sherlock-project/sherlock/releases/tag/v0.16.2) and [PyPI metadata](https://pypi.org/project/sherlock-project/0.16.2/) identify `sherlock-project` 0.16.2 and Python >=3.9,<4.0. Confirm the interpreter, venv module, and dependency wheels (including pandas) work on the host. The [official installation guide](https://sherlockproject.xyz/installation) documents Python package installation. This example isolates and pins the package:

```sh
python3 -m venv "$HOME/.venvs/fx1-sherlock-0.16.2"
"$HOME/.venvs/fx1-sherlock-0.16.2/bin/python" -m pip install "sherlock-project==0.16.2"
"$HOME/.venvs/fx1-sherlock-0.16.2/bin/python" -m pip check
"$HOME/.venvs/fx1-sherlock-0.16.2/bin/sherlock" --help
"$HOME/.venvs/fx1-sherlock-0.16.2/bin/sherlock" --version
```

Record the executable path, version, Python version, dependency check, and date in the trusted worker inventory. Lock resolved dependencies for the selected interpreter, ideally with artifact hashes. For upgrades, verify the release and use a separate versioned venv. Switch inventory only after checks pass. To remove Sherlock, withdraw its capability record and remove only the dedicated venv (or run that venv’s Python with `-m pip uninstall sherlock-project`). These commands have not been run here.

## Evidence import

Use the operator-gated [assessment review](assessment-review.md). Include `tool: Sherlock`, a `toolVersion` string (for example `0.16.2`), a single ASCII `username` (1–32 characters, begins alphanumeric; periods, underscores and hyphens allowed afterward), `investigationPurpose`, `executedAt` (UTC ISO), and `provenance: external_sherlock_report` with the assessment and authorization UUIDs. Each observation contains a unique `evidenceRef`, HTTPS `sourceUrl` with no credentials, query or fragment, `observedAt` (UTC ISO), and `status`: `found`, `not_found`, `unavailable`, or `inconclusive`. Reports allow up to 100 distinct URLs for one username and retain the imported/unverified marker. Authorization and purpose are operator supplied.

Keep only public source metadata. Never submit credentials, private account data, raw responses, or identity assertions. Honor site terms, access restrictions, and limits for any externally collected evidence. URLs are rendered as text and never fetched. A username match is not proof that accounts belong to the same person. Review and optional archive remain limited to the existing operator session. No AI consumer is wired to these records. Live request limits, timeouts, and cancellation are not implemented by the offline import adapter.
