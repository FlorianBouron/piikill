# piikill

Zero-latency, local-first Rust CLI that scrubs and reversibly pseudonymizes PII and secrets
before they reach LLMs in Claude Code, Codex, OpenCode, and Antigravity.

`alice@acme.com` becomes `[EMAIL_1]`, `postgres://user:pass@10.0.0.42/prod` becomes
`[DB_URI_1]` — but the LLM keeps the full structural and relational context, and
`piikill restore` maps every token back from the local encrypted vault. No telemetry,
no network calls, ever.

## Install

```sh
cargo install --path .
```

## Usage

```sh
# Scrub stdin (Unix pipe filter)
echo "Connect postgres://admin:s3cr3t@10.0.0.42:5432/prod for florian@piikill.com (v1.2.3)" | piikill scrub
# -> Connect [DB_URI_1] for [EMAIL_1] (v1.2.3)

# De-anonymize
piikill scrub < data.txt | piikill restore

# Scrub a command's output while preserving its exit code
piikill exec -- git log -p

# Preview matches without touching the vault
piikill scrub --dry-run < log.txt

# Modes: pseudonymize ([EMAIL_1]) | redact ([REDACTED]) | hash ([EMAIL:a1b2c3])
piikill scrub --mode redact < .env

# Local telemetry (counts only, never raw PII)
piikill stats [--history] [--json]

# Wipe the session vault
piikill purge [--expired]
```

## What gets masked

- **Emails** → `[EMAIL_N]`, **IPv4/IPv6** → `[IP_N]`, **phones** (E.164/international) → `[PHONE_N]`
- **Credit cards** (Luhn-validated), **IBANs** (mod-97), **SSNs** → `[CARD_N]` / `[IBAN_N]` / `[SSN_N]`
- **Secrets**: AWS, Anthropic, OpenAI, Stripe, GitHub, Cloudflare tokens, Bearer tokens → `[SECRET_N]`
- **JWTs** → `[JWT_N]`, **DB URIs with credentials** → `[DB_URI_N]`, **PEM private keys** → `[PRIVATE_KEY_N]`
- Your current OS username in home paths → `/Users/[USER_N]/...`

Code-aware false-positive suppression keeps loopback/private-test IPs, doc domains
(`example.com`), SemVer strings (`v1.2.3`), git SHAs, UUIDs, and decorators
(`@Override`) untouched.

## Configuration

`~/.config/piikill/config.toml` (defaults apply when missing):

```toml
[general]
mode = "pseudonymize"          # "pseudonymize" | "redact" | "hash"
vault_ttl_hours = 24
ner_enabled = false            # reserved for the optional local NER tier

[detectors]
emails = true
ip_addresses = true
phone_numbers = true
credit_cards = true            # also governs IBANs and SSNs
secrets_and_keys = true        # also governs JWTs, DB URIs, PEM keys
system_paths = true
db_uris = true

[allowlist]
domains = ["example.com", "localhost", "github.com", "crates.io", "npmjs.org"]
ips = ["127.0.0.1", "0.0.0.0", "::1"]
paths = []
regex_ignore = ["^[0-9a-f]{40}$"]

[custom_rules]
customer_id = "CUST-[0-9]{6}"
```

## Vault & security

- Mappings live in an encrypted SQLite database at `~/.local/share/piikill/vault.db`
  (XChaCha20-Poly1305, 256-bit key).
- The key is stored in the OS Keychain; on headless Linux it falls back to a
  `0600`-permission keyfile.
- Raw PII buffers are zeroized immediately after use.
- Session TTL is 24h (configurable); identical values always map to the same token
  within a session.
- For CI and tests, set `PIIKILL_VAULT_DB` (path) and `PIIKILL_VAULT_KEY`
  (64 hex chars) to bypass the keychain entirely.

## Performance

Deterministic regex/aho-corasick detection with streaming, line-oriented processing.
Typical hook-sized inputs add a few milliseconds of overhead.

## Roadmap

- Phase 2: `piikill init` / `piikill rewrite` — agent hook integration (Claude Code,
  Codex CLI, OpenCode, Antigravity/Gemini, Cursor).
- Phase 3: optional local NER tier (`--deep`) for persons, addresses, organizations.

## License

Apache-2.0
