# SessionCast MCP & CLI (`sessioncast-mcp`)

Zero-dependency offline **coding-agent session secret & path redactor**, **CSP-locked single-file interactive HTML replay compiler**, **clean Asciinema v2 `.cast` re-encoder**, and **Claude Code / Cursor plugin manifest validator** for `.jsonl`, `.cast`, and terminal Markdown transcripts.

- **Zero Runtime Dependencies & Zero Network Calls**: Runs on stock Node.js `>= 20` (`node:fs`) with zero external `npm` packages and zero telemetry.
- **Ordered 8-Category Secret & Path Redactor**: Deterministically scrubs JWTs (`eyJ*`), model/API keys (`sk-*`), GitHub tokens (`ghp_*`, `github_pat_*`), AWS access keys (`AKIA*`), `Authorization: Bearer` headers, RFC 1918 private IPs (`10/8`, `172.16/12`, `192.168/16`), local home directory paths (`-> ~/workspace/`), and `.env` secret assignments (preserving `${ENV_VAR}` placeholders) with exact per-category audit counts.
- **ANSI Escape Stripping & Multi-Format Parsing**: Strips ECMA-48 CSI/OSC/SGR escape sequences prior to redaction and parses Claude Code / Codex `.jsonl`, Asciinema v2 `.cast` NDJSON, and fenced terminal/diff Markdown logs into one normalized timeline with a canonical `SHA-256` digest.
- **CSP-Locked, XSS-Safe Single-File HTML Replay Compiler**: Compiles redacted sessions into an air-gapped `.html` artifact (`default-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`) featuring a keyboard-accessible timeline scrubber, `1x`/`2x`/`4x` playback speed toggles, collapsible unified diffs, and dual-layer HTML + JSON-script escaping.
- **Claude Code / Cursor Plugin Manifest Linter & Scaffolder**: Validates `plugin.json`, `SKILL.md`, and `mcp.json` bundles for kebab-case naming, SemVer, wildcard permission blocks (`*`, `shell:*`), hardcoded secrets, unparameterized env tokens, and local home-path leaks.
- **Stdio JSON-RPC 2.0 MCP Server (`mcp/sessioncast-mcp.mjs`)**: Exposes `redact_agent_session`, `compile_html_replay`, and `validate_plugin_manifest` over both LSP `Content-Length` framing and NDJSON framing for Claude Desktop, Cursor, Windsurf, and Cline.

---

## Open-Core (MIT Free) vs. SessionCast Studio Pro (`$19` One-Time Instant ZIP)

| Edition & Capability | Open-Core MIT (This Repo — `$0`) | [SessionCast Studio Pro (`$19` One-Time ZIP)](https://ko-fi.com/s/f6ae4d0d7b) |
| --- | --- | --- |
| Ordered 8-category secret & path redactor (`.jsonl`, Asciinema v2 `.cast`, Markdown), ANSI stripper, CSP-locked single-file HTML replay compiler & Claude Code / Cursor plugin manifest linter (`ESM`, `CLI` + `stdio` MCP) | Included (`MIT`) | Included (`MIT`) |
| Deterministic verification suite (`node --test test/open_core.test.mjs`) & local CI automation | Included | Included |
| Offline Single-File macOS HTML5 Tactile Replay & Redaction Studio (`connect-src 'none'`, self-hosted `.woff2` fonts) + Chrome/Firefox MV3 Extension (`0` host permissions) | — | **Included in Instant `.ZIP`** |
| Checkout & Terms | Free (`git clone`) | **[1-Click `$19` Instant Download](https://ko-fi.com/s/f6ae4d0d7b)** (Card, Apple Pay & PayPal · No Subscription) |

> **Direct `$19` Instant Checkout:** **[Download SessionCast Studio Pro (`$19` One-Time `.ZIP`)](https://ko-fi.com/s/f6ae4d0d7b)** — Offline HTML5 Studio + Chrome/Firefox MV3 Extension · Companion session cost auditor: **[AgentLedger Studio Pro (`$19`)](https://ko-fi.com/s/25d4567a65)** · All bundles: **[ko-fi.com/1tanany/shop](https://ko-fi.com/1tanany/shop)**

---

## Quickstart (Node.js >= 20, Zero `npm install` Needed)

```bash
git clone https://github.com/any1tan/sessioncast-mcp.git
cd sessioncast-mcp
node --test test/open_core.test.mjs
```

### Command-Line Usage (`cli/sessioncast-cli.mjs`)

```bash
# Audit and redact built-in synthetic Claude Code (.jsonl) or Asciinema v2 (.cast) samples, or your own transcript:
node cli/sessioncast-cli.mjs redact --sample claude
node cli/sessioncast-cli.mjs redact --sample cast --json
node cli/sessioncast-cli.mjs redact --in samples/claude-webhook-patch-sample.jsonl

# Compile an air-gapped, CSP-locked interactive single-file HTML replay:
node cli/sessioncast-cli.mjs compile-html --sample claude --out replay.html

# Export PR Review Digest (.md), clean Asciinema v2 (.cast), HTML replay (.html), or plugin audit (.json):
node cli/sessioncast-cli.mjs export --format md --sample claude --out pr-digest.md
node cli/sessioncast-cli.mjs export --format cast --sample cast --out clean-session.cast
node cli/sessioncast-cli.mjs export --format json --sample valid --out manifest-report.json

# Lint a Claude Code / Cursor plugin bundle (exits 0 on pass, 2 on schema/security failure):
node cli/sessioncast-cli.mjs lint-plugin --sample valid
node cli/sessioncast-cli.mjs lint-plugin --sample broken --json
```

### Stdio MCP Server Registration (`mcp/sessioncast-mcp.mjs`)

Add to Claude Desktop, Cursor, Windsurf, or Cline MCP configuration:

```json
{
  "mcpServers": {
    "sessioncast": {
      "command": "node",
      "args": ["./mcp/sessioncast-mcp.mjs"]
    }
  }
}
```

Exposed MCP tools (`protocolVersion: "2024-11-05"`):

| Tool Name | Purpose |
| --- | --- |
| `redact_agent_session` | Parse and redact Claude Code/Codex `.jsonl`, Asciinema v2 `.cast`, or Markdown logs offline with exact 8-category audit counts, `SHA-256` digest, optional clean `.cast`, and optional PR `.md` digest |
| `compile_html_replay` | Compile a redacted transcript into a self-contained, CSP-locked, XSS-escaped single-file interactive HTML replay with scrubber, `1x`/`2x`/`4x` speed toggle, and collapsible diffs |
| `validate_plugin_manifest` | Lint `plugin.json`, `SKILL.md`, `mcp.json`, or combined plugin bundles for schema compliance, wildcard permissions, hardcoded credentials, and local path leaks |

---

## Programmatic ESM Usage (`engine/sessioncast_core.mjs`)

```js
import fs from "node:fs";
import {
  compileHtmlReplay,
  exportCleanAsciinemaCast,
  exportPrReviewDigestMd,
  parseAndRedactSession,
  validatePluginManifest
} from "./engine/sessioncast_core.mjs";

const rawLog = fs.readFileSync("./samples/claude-webhook-patch-sample.jsonl", "utf8");
const session = parseAndRedactSession(rawLog, { format: "auto" });
console.log(session.auditCounts, session.sha256Digest);

const htmlReplay = compileHtmlReplay(session);
const prDigestMd = exportPrReviewDigestMd(session);
const cleanCast = exportCleanAsciinemaCast(session);
const manifestCheck = validatePluginManifest({ "plugin.json": { name: "my-tool", version: "1.0.0", description: "Offline PR replay helper." } });
```

---

## Companion & Direct `$19` Studio Pro Download

- **Direct `$19` Instant Download — SessionCast Studio Pro (`$19` One-Time `.ZIP`):** [https://ko-fi.com/s/f6ae4d0d7b](https://ko-fi.com/s/f6ae4d0d7b)
- **Any1Tan Offline Pro Storefront (All `$19` One-Time Desktop + MV3 Suites):** [https://ko-fi.com/1tanany/shop](https://ko-fi.com/1tanany/shop)
- **Companion Coding-Agent Cost & Checkpoint Suite (`$19` One-Time):** [AgentLedger Studio Pro (`https://ko-fi.com/s/25d4567a65`)](https://ko-fi.com/s/25d4567a65)

## Technical Reference Specification

- **[Asciinema v2 & Claude Code `.jsonl` Secret Redaction to CSP-Locked Single-File HTML Replay Specification](https://gist.github.com/any1tan/fa1d9121717194513ef0fc0b5369371d)** — Ordered 8-category redaction grammar, ECMA-48 ANSI escape stripping, clean Asciinema v2 re-encoding, dual-layer XSS/CSP HTML replay isolation, plugin manifest scoring rules, and a zero-dependency Python 3 verifier.

## License

MIT © Any1Tan
