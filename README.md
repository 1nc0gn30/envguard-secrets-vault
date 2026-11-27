<div align="center">
  <img src="banner.png" alt="EnvGuard Secrets Vault v2.6.0 Banner" width="100%" />
</div>

# EnvGuard Secrets Vault (`v2.6.0`)

[![Zoth Studio v2 Dossier](https://img.shields.io/badge/Zoth_Studio_v2-Dossier-E8C46A?style=flat-square)](https://zoth.nullai.tech/tools/envguard-secrets-vault)
[![Loopback Daemon](https://img.shields.io/badge/Daemon-127.0.0.1%3A8088-38BDF8?style=flat-square)](http://127.0.0.1:8088)
[![Cipher](https://img.shields.io/badge/Cipher-PBKDF2_600k_+_AES--256--CTR--HMAC-046C4E?style=flat-square)](#architecture)
[![MCP Server](https://img.shields.io/badge/MCP-11_Stdio_Tools-7A5912?style=flat-square)](#cli--mcp-usage)
[![License: MIT](https://img.shields.io/badge/License-MIT-046C4E?style=flat-square)](LICENSE)

Zero-dependency `.env` secret scanner, credential masker, authenticated **PBKDF2-HMAC-SHA256 (600k) + AES-256-CTR + HMAC-SHA256** vault, GF(256) Shamir's Secret Sharing quorum engine with SHA-256 share verification, TTL secret rotation sentinel, and 11-tool Model Context Protocol (MCP) server.

## What It Does

**EnvGuard Secrets Vault** (`envguard-secrets-vault`, `v2.6.0`) audits `.env` configurations for exposed provider tokens and frontend bundle leaks (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`), redacts sensitive credentials, seals `.env` payloads with Encrypt-then-MAC cryptography interoperable byte-for-byte between Python and browser Web Crypto, splits master keys across custodians via GF(256) Shamir secret sharing with per-share SHA-256 checksum verification, and enforces TTL rotation schedules.

| Property | Value |
| :--- | :--- |
| **Tool ID** | `envguard-secrets-vault` (`v2.6.0`) |
| **Category** | `Security & Recon` |
| **Loopback Server** | `http://127.0.0.1:8088` (`server.py --host 127.0.0.1 --port 8088`) |
| **Zoth Studio v2 Route** | `https://zoth.nullai.tech/tools/envguard-secrets-vault` / `http://127.0.0.1:3000/tools/envguard-secrets-vault` |
| **Cryptography** | `PBKDF2-HMAC-SHA256` (`600,000` default, bounded `[100,000, 2,000,000]`) + `AES-256-CTR` (128-bit counter, NIST FIPS 197) + `HMAC-SHA256` Encrypt-then-MAC |
| **MCP Protocol** | JSON-RPC 2.0 over `stdio` (`python3 -m envguard_secrets_vault mcp` — 11 tools) |
| **License & Pricing** | MIT — 100% Free & Open-Access (zero paywalls) |

## How It Works (Architecture & Security)

- **Hardened Loopback HTTP Server (`server.py`, `ui_server.py`)**: Binds to `127.0.0.1:8088` by default, enforces strict loopback `Host` validation (`403`), exact-port loopback CORS `Origin` allowlists (zero `ACAO: *`), `1 MiB` request body limit (`413`), strict JSON/integer validation (`400`), disabled directory listings (`403`), `HEAD` support, all 4 HTTP security headers (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `CSP`), and strictly disables arbitrary host filesystem `path` read/write over HTTP.
- **Unified Canonical Cryptography (`mcp_server.py`, `vault.py`, `public/index.html`)**: Both `EncryptedVault` and `vault_encrypt` / `vault_decrypt` use NIST FIPS 197 `AES-256-CTR` (128-bit big-endian counter) + `HMAC-SHA256` Encrypt-then-MAC with `PBKDF2-HMAC-SHA256` (`600,000` default iterations, strictly bounded `[100,000, 2,000,000]`). Payloads encrypted in Python decrypt cleanly in browser Web Crypto and vice versa.
- **Shamir Quorum Integrity (`shamir_quorum.py`)**: Splits secrets over GF(256) (polynomial `0x11B`) into `(k, n)` armored shares and verifies every share's embedded SHA-256 checksum on reconstruction (`reconstruct_secret()`), rejecting tampered shares with `ValueError`.
- **Dual-Theme Workstation (`public/index.html`)**: Editorial Ivory Light and Obsidian Gold Dark themes (`?theme=light|dark`, `prefers-color-scheme`, header toggle) with zero external CDN/font requests, wired directly to `:8088/api/*` with automatic 100% client-side WebCrypto fallback offline.

## Quickstart

```bash
git clone https://github.com/1nc0gn30/envguard-secrets-vault.git
cd envguard-secrets-vault
pip install -e .

# Start the hardened loopback REST & Web Workstation on http://127.0.0.1:8088
python3 server.py --host 127.0.0.1 --port 8088
```

### REST API Endpoints (`127.0.0.1:8088`)

| Method | Route | Description |
| :--- | :--- | :--- |
| `GET`, `HEAD` | `/health`, `/api/health` | Service health check (`status`, `version`, `port`). |
| `GET`, `HEAD` | `/api/diagnostics` | Runtime Python, OS, cipher suite, and detector catalog. |
| `GET`, `POST` | `/api/mcp/config` | Generates MCP client JSON configs (`claude`, `cursor`, `cline`, `zed`). |
| `POST` | `/api/scan` | Scans inline `.env` content and returns `score`, `grade`, `passed`, and `findings`. |
| `POST` | `/api/mask` | Masks sensitive values (`partial` or `full`). |
| `POST` | `/api/example` | Synthesizes a sanitized `.env.example` template. |
| `POST` | `/api/encrypt`, `/api/decrypt` | Encrypts or decrypts armored/JSON `AES-256-CTR-HMAC-SHA256` vaults. |
| `POST` | `/api/diff` | Compares two `.env` payloads for missing keys and value/type drift. |
| `POST` | `/api/shamir/split`, `/api/shamir/combine` | Splits or reconstructs checksum-verified GF(256) Shamir shares. |
| `POST` | `/api/rotation/audit`, `/api/rotation/execute` | Audits inline TTL metadata or rotates expired secret keys. |
| `POST` | `/api/export/zip`, `/api/export-zip` | Exports hardened ZIP archive (`.env.example`, `.env.masked`, audit report, MCP configs). |

## CLI & MCP Usage

### ZothOS CLI & Braille TUI

```bash
# Scan a .env file or directory (preserves caller working directory)
envguard-secrets-vault scan .env --json --min-score 80

# CI/CD pre-commit security gate
envguard-secrets-vault check ./examples --min-score 85 --format json

# Mask credentials or synthesize .env.example
envguard-secrets-vault mask .env --mode partial
envguard-secrets-vault example .env --output .env.example

# Encrypt and decrypt canonical armored vaults (PBKDF2 600k + AES-256-CTR-HMAC)
envguard-secrets-vault encrypt .env --out .env.enc
envguard-secrets-vault decrypt .env.enc --out .env.restored

# Shamir (k, n) quorum split & verified reconstruction
envguard-secrets-vault shamir split "MasterSigningSecret" -k 3 -n 5 --json

# Secret rotation audit and diff
envguard-secrets-vault rotate .env --audit-only --json
envguard-secrets-vault rotate .env --diff

# Built-in self-test, JSON telemetry, and live Braille TUI
envguard-secrets-vault test
envguard-secrets-vault --json
envguard-secrets-vault-tui --once --json
```

### Model Context Protocol (MCP) Server — 11 Native Stdio Tools

```json
{
  "mcpServers": {
    "envguard": {
      "command": "python3",
      "args": ["-m", "envguard_secrets_vault", "mcp"]
    }
  }
}
```

Exposed stdio MCP tools: `env_scan_secrets`, `env_mask_variables`, `env_generate_example`, `env_vault_encrypt`, `env_vault_decrypt`, `env_diff_environments`, `env_get_diagnostics`, `env_shamir_split`, `env_shamir_combine`, `env_audit_rotation`, `env_rotate_secrets`.

## Testing & Verification

```bash
python3 -m pytest -q
python3 -m envguard_secrets_vault test
```

## Support

100% free and open-access software with zero paywalls. Optional support:
- [Buy Us a Coffee (Stripe)](https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X)
- Solana Tip: `GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK`

---

Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform · [GitHub](https://github.com/1nc0gn30/envguard-secrets-vault) · [nullai.tech](https://nullai.tech)
