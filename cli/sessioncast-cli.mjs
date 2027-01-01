#!/usr/bin/env node
/**
 * SessionCast Redacted Coding-Agent Replay & Plugin Packager POSIX CLI (v1.0.0)
 *
 * Commands:
 *   redact       --in <file> | --sample claude|cast [--json]
 *   compile-html --in <file> | --sample claude|cast [--out <file.html>]
 *   lint-plugin  --in <file> | --sample valid|broken [--json]
 *   export       --format html|md|cast|json [--in <file> | --sample claude|cast|valid|broken] [--out <file>]
 *   verify-key   --key <SESSIONCAST....> [--json]
 */
import fs from "node:fs";
import {
  PRODUCT_VERSION,
  PUBLIC_ED25519_JWK,
  compileHtmlReplay,
  exportCleanAsciinemaCast,
  exportPrReviewDigestMd,
  exportValidatedPluginManifestJson,
  getSamplePluginBundle,
  getSampleSession,
  parseAndRedactSession,
  validatePluginManifest,
  verifyProLicenseKey
} from "../engine/sessioncast_core.mjs";

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok.startsWith("--")) {
      const k = tok.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        args[k] = true;
      } else {
        args[k] = next;
        i += 1;
      }
    } else {
      args._.push(tok);
    }
  }
  return args;
}

function readInputText(args, fallbackKind = "session") {
  if (args.in) {
    return fs.readFileSync(args.in, "utf8");
  }
  if (fallbackKind === "plugin") {
    return getSamplePluginBundle(args.sample || "broken");
  }
  return getSampleSession(args.sample || "claude");
}

function writeOut(text, outPath) {
  if (outPath) {
    fs.writeFileSync(outPath, text, "utf8");
  } else {
    process.stdout.write(text);
  }
}

function printHelp() {
  const help = [
    `SessionCast Studio Pro CLI v${PRODUCT_VERSION} (100% Offline)`,
    "",
    "Usage:",
    "  sessioncast-cli.mjs redact       [--in <log>] [--sample claude|cast] [--json]",
    "  sessioncast-cli.mjs compile-html [--in <log>] [--sample claude|cast] [--out replay.html]",
    "  sessioncast-cli.mjs lint-plugin  [--in <manifest>] [--sample valid|broken] [--json]",
    "  sessioncast-cli.mjs export       --format html|md|cast|json [--in <file>] [--sample ...] [--out <file>]",
    "  sessioncast-cli.mjs verify-key   --key <SESSIONCAST.payload.sig> [--json]",
    ""
  ].join("\n");
  process.stdout.write(help);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0] || "help";

  if (cmd === "help" || args.help) {
    printHelp();
    return;
  }

  if (cmd === "redact") {
    const raw = readInputText(args, "session");
    const session = parseAndRedactSession(raw, { format: args.format || "auto" });
    if (args.json) {
      writeOut(JSON.stringify(session, null, 2) + "\n", args.out);
    } else {
      const summary = [
        `SessionCast Redaction Audit (${session.format})`,
        `Title: ${session.title}`,
        `Events: ${session.eventCount} | Diffs: ${session.diffCount} | Duration: ${session.durationSec.toFixed(1)}s`,
        `Scrubbed Total: ${session.auditCounts.totalRedactions} (API:${session.auditCounts.apiKeys} GH:${session.auditCounts.githubTokens} AWS:${session.auditCounts.awsKeys} JWT:${session.auditCounts.jwtTokens} Bearer:${session.auditCounts.bearerHeaders} IP:${session.auditCounts.privateIps} Path:${session.auditCounts.localPaths} Env:${session.auditCounts.envSecrets})`,
        `SHA-256: ${session.sha256Digest}`,
        ""
      ].join("\n");
      writeOut(summary, args.out);
    }
    return;
  }

  if (cmd === "compile-html") {
    const raw = readInputText(args, "session");
    const html = compileHtmlReplay(raw, { format: args.format || "auto" });
    writeOut(html, args.out);
    return;
  }

  if (cmd === "lint-plugin") {
    const raw = readInputText(args, "plugin");
    const res = validatePluginManifest(raw);
    if (args.json) {
      writeOut(exportValidatedPluginManifestJson(res), args.out);
    } else {
      const lines = [
        `SessionCast Plugin Manifest Linter (${res.detectedType})`,
        `Status: ${res.valid ? "PASS" : "FAIL"} | Score: ${res.score}/100 | Errors: ${res.errors.length} | Warnings: ${res.warnings.length}`,
        ...res.errors.map((e) => `  [ERROR] ${e.file} (${e.code}): ${e.message}`),
        ...res.warnings.map((w) => `  [WARN]  ${w.file} (${w.code}): ${w.message}`),
        ""
      ];
      writeOut(lines.join("\n"), args.out);
    }
    if (!res.valid && !args.allowErrors) {
      process.exitCode = 2;
    }
    return;
  }

  if (cmd === "export") {
    const fmt = String(args.format || "html").toLowerCase();
    if (fmt === "json") {
      const raw = readInputText(args, "plugin");
      const out = exportValidatedPluginManifestJson(raw);
      writeOut(out, args.out);
      return;
    }
    const raw = readInputText(args, "session");
    const session = parseAndRedactSession(raw, { format: "auto" });
    if (fmt === "html") writeOut(compileHtmlReplay(session), args.out);
    else if (fmt === "md") writeOut(exportPrReviewDigestMd(session), args.out);
    else if (fmt === "cast") writeOut(exportCleanAsciinemaCast(session), args.out);
    else {
      process.stderr.write(`Unsupported export format: ${fmt}\n`);
      process.exit(1);
    }
    return;
  }

  if (cmd === "verify-key") {
    const check = await verifyProLicenseKey(args.key, PUBLIC_ED25519_JWK);
    if (args.json) {
      process.stdout.write(JSON.stringify(check, null, 2) + "\n");
    } else if (check.valid) {
      process.stdout.write(`VALID Pro License (${check.payload.orderRef}, edition ${check.payload.edition})\n`);
    } else {
      process.stdout.write(`INVALID License (${check.reason})\n`);
    }
    if (!check.valid) process.exitCode = 1;
    return;
  }

  process.stderr.write(`Unknown command: ${cmd}\n`);
  printHelp();
  process.exit(1);
}

main().catch((err) => {
  process.stderr.write(`CLI ERROR: ${err.message}\n`);
  process.exit(1);
});
