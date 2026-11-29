# piikill

Zero-latency, local-first Rust CLI that scrubs and reversibly pseudonymizes PII and secrets
before they reach LLMs in Claude Code, Codex, OpenCode, and Antigravity.

`alice@acme.com` becomes `[EMAIL_1]`, `postgres://user:pass@10.0.0.42/prod` becomes
`[DB_URI_1]` — but the LLM keeps the full structural and relational context, and
`piikill restore` maps every token back from the local encrypted vault. No telemetry,
no network calls, ever.

## Install

**macOS & Linux (prebuilt binaries)** — download a `tar.gz` from
[Releases](https://github.com/FlorianBouron/piikill/releases), extract, and put
`piikill` on your `PATH`:

```sh
VERSION=0.1.0 TARGET=aarch64-apple-darwin   # or x86_64-apple-darwin, x86_64-unknown-linux-musl, aarch64-unknown-linux-musl
curl -LO "https://github.com/FlorianBouron/piikill/releases/download/v${VERSION}/piikill-${VERSION}-${TARGET}.tar.gz"
tar -xzf "piikill-${VERSION}-${TARGET}.tar.gz"
sudo mv "piikill-${VERSION}-${TARGET}/piikill" /usr/local/bin/
```

**From source:**

```sh
cargo install --git https://github.com/FlorianBouron/piikill
# or, from a clone:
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

## Agent hooks (Phase 2)

Wire `piikill` into your coding agents so their shell commands and tool outputs are
scrubbed automatically:

```sh
piikill init                 # project-scoped Claude Code hooks (.claude/settings.json + PIIKILL.md + CLAUDE.md)
piikill init -g              # global (~/.claude)
piikill init --codex --opencode --agent cursor --agent antigravity --agent gemini
piikill init --all -g        # every supported agent, global scope
piikill init --show          # installed/missing status across all agents
piikill init --uninstall     # remove exactly what init added
```

What gets installed:

| Agent | Files |
|---|---|
| Claude Code | `PreToolUse` hook on `Bash` (`piikill rewrite`) in `settings.json`, `PIIKILL.md` instructions, `@PIIKILL.md` reference in `CLAUDE.md` |
| Codex CLI | usage rules in `AGENTS.md` + `PIIKILL.md` (`~/.codex/` globally, project root locally) |
| OpenCode | TypeScript plugin (`plugins/piikill.ts`) piping tool output through `piikill scrub` |
| Cursor | `.cursor/rules/piikill.mdc` |
| Antigravity / Gemini | `GEMINI.md` block + project-scoped `.agents/rules/antigravity-piikill-rules.md` |

Everything is idempotent and reversible: markdown injections are wrapped in
`<!-- piikill:start -->` / `<!-- piikill:end -->` markers, `settings.json` patches
preserve foreign keys, and `--uninstall` removes only piikill-owned pieces.

### `piikill rewrite`

The hook helper. In argv mode it prints the scrubbed equivalent of a command:

```sh
piikill rewrite git push origin main   # -> piikill exec -- git push origin main
piikill rewrite touch 'a b'           # -> piikill exec -- touch 'a b'
piikill rewrite 'for i in 1 2; do echo $i; done'
# -> piikill exec -- bash -c 'for i in 1 2; do echo $i; done'
```

Shell builtins and compound commands are wrapped under `bash -c`; `cd`/`pwd`-style
commands (`[rewrite].skip_commands`) pass through, as does anything when
`PIIKILL_RAW=1` is set — the escape hatch for when you need unsanitized output.

In hook mode (no arguments) it reads a Claude Code `PreToolUse` payload from stdin
and emits the hook response with `updatedInput.command` rewritten; unknown payloads
fail open so the agent is never blocked.

### Composability with RTK

When both are installed, `piikill` wraps `rtk` (`piikill exec -- rtk git log`): token
compression happens first, then PII scrubbing sanitizes the compressed output.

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

[rewrite]
skip_commands = ["cd", "pwd", "exit", "export", "source", "alias", "unset"]
skip_patterns = []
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

- Phase 2: ✅ `piikill init` / `piikill rewrite` — agent hook integration (Claude Code,
  Codex CLI, OpenCode, Antigravity/Gemini, Cursor).
- Phase 3: optional local NER tier (`--deep`) for persons, addresses, organizations.

## License

Apache-2.0
