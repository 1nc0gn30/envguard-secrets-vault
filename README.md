<div align="center">

# EnvGuard Secrets Vault

`.env` scanner, AES-256-CTR vault, Shamir quorum, rotation audit, and MCP server — v2.7.0, zero dependencies.

[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/version-2.7.0-blue?style=flat-square)](pyproject.toml)
[![Python](https://img.shields.io/badge/python-%3E%3D3.8-blue?style=flat-square)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-pytest-blue?style=flat-square)](tests/)

</div>

| | |
|---|---|
| Cipher: PBKDF2-HMAC-SHA256 (600k) + AES-256-CTR + HMAC-SHA256 | Server: `http://127.0.0.1:8088` via `server.py` |
| MCP: 11 stdio tools via `python3 -m envguard_secrets_vault mcp` | Dependencies: none (`dependencies = []` in `pyproject.toml`) |

## 30-Second Quickstart

```bash
git clone https://github.com/1nc0gn30/envguard-secrets-vault.git
cd envguard-secrets-vault
pip install -e .
python3 server.py --host 127.0.0.1 --port 8088
```

Open `http://127.0.0.1:8088`, or run a scan:

```bash
envguard scan .env --json --min-score 80
python3 -m pytest -q
```

## How It Fits Together

```mermaid
flowchart LR
    A[.env file] --> B[scan / check]
    B --> C{score >= threshold?}
    C -- no --> D[mask / example / diff]
    C -- yes --> E[encrypt to vault]
    E --> F[shamir split k-of-n]
    F --> G[rotate on TTL expiry]
    B --> H[MCP stdio: 11 tools]
    B --> I[REST: 127.0.0.1:8088 /api/*]
```

## CLI and API

| Area | Command / Route | Purpose |
|---|---|---|
| CLI | `envguard scan .env --json --min-score 80` | Scan file or directory, JSON output |
| CLI | `envguard check ./examples --min-score 85 --format json` | Pre-commit gate for CI |
| CLI | `envguard mask .env --mode partial` | Redact values in place or stdout |
| CLI | `envguard example .env --output .env.example` | Write sanitized template |
| CLI | `envguard encrypt .env --out .env.enc` | Encrypt to armored vault |
| CLI | `envguard decrypt .env.enc --out .env.restored` | Decrypt vault to plaintext |
| CLI | `envguard diff .env.a .env.b` | Compare keys and value drift |
| CLI | `envguard shamir split "SECRET" -k 3 -n 5 --json` | Split into 5 shares, quorum 3 |
| CLI | `envguard shamir combine --json` | Reconstruct and verify checksums |
| CLI | `envguard rotate .env --audit-only --json` | Audit TTL metadata |
| CLI | `envguard serve --host 127.0.0.1 --port 8088` | Start loopback server |
| CLI | `envguard test` | Built-in engine verification |
| MCP | `python3 -m envguard_secrets_vault mcp` | Start 11-tool stdio server |
| API | `GET /api/health`, `GET /api/diagnostics` | Health and runtime info |
| API | `POST /api/scan`, `POST /api/mask` | Scan content, mask values |
| API | `POST /api/example`, `POST /api/diff` | Template, environment diff |
| API | `POST /api/encrypt`, `POST /api/decrypt` | Vault encrypt and decrypt |
| API | `POST /api/shamir/split`, `POST /api/shamir/combine` | Share split and combine |
| API | `POST /api/rotation/audit`, `POST /api/rotation/execute` | TTL audit and rotation |
| API | `POST /api/mcp/config`, `POST /api/export/zip` | Client configs, ZIP export |

MCP tools: `env_scan_secrets`, `env_mask_variables`, `env_generate_example`, `env_vault_encrypt`, `env_vault_decrypt`, `env_diff_environments`, `env_get_diagnostics`, `env_shamir_split`, `env_shamir_combine`, `env_audit_rotation`, `env_rotate_secrets`.

## Verification

```bash
python3 -m pytest -q
python3 -m envguard_secrets_vault test
```

<details>
<summary>Repository tree</summary>

```text
server.py                  # loopback entrypoint (127.0.0.1:8088)
src/envguard_secrets_vault/
  cli.py                   # serve, scan, check, mask, example, encrypt, decrypt, diff, shamir, rotate, mcp, test
  mcp_server.py            # 11 stdio tools + /api/* handlers
  ui_server.py             # static server for public/
  scanner.py               # detectors (NEXT_PUBLIC_, VITE_, REACT_APP_)
  vault.py                 # PBKDF2 + AES-256-CTR + HMAC
  shamir_quorum.py         # GF(256) shares with SHA-256 verification
  secret_rotation_sentinel.py
  transformer.py ci_gate.py entropy_analyzer.py compat.py
bin/
  envguard-secrets-vault   # wrapper (preserves caller cwd)
  envguard-secrets-vault-tui
  envguard.js
public/index.html          # Web Workstation, no external requests
tests/                     # test_scanner, test_vault, test_shamir_quorum, test_rotation_sentinel, test_mcp, ...
examples/
electron/main.cjs
```

</details>

## License and Attribution

MIT — see [LICENSE](LICENSE). Built by Neal Frazier Tech ([@1nc0gn30](https://github.com/1nc0gn30)) / NullAI Platform. Source: [1nc0gn30/envguard-secrets-vault](https://github.com/1nc0gn30/envguard-secrets-vault).


## What It Does

Local-first Google Material 3 workstation & Model Context Protocol (MCP) integration.


## Quickstart

Run `envguard --help` to scan local `.env` files.


## CLI & MCP Usage

Supports both CLI and Model Context Protocol (MCP) tool execution.
