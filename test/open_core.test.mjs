import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_REDACTION_RULES,
  PRODUCT_VERSION,
  PUBLIC_ED25519_JWK,
  compileHtmlReplay,
  exportCleanAsciinemaCast,
  exportPrReviewDigestMd,
  exportValidatedPluginManifestJson,
  getSamplePluginBundle,
  getSampleSession,
  parseAndRedactSession,
  redactText,
  scaffoldPluginBundle,
  sha256Hex,
  stripAnsi,
  validatePluginManifest,
  verifyProLicenseKey
} from "../engine/sessioncast_core.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(ROOT, "cli", "sessioncast-cli.mjs");
const MCP_PATH = path.join(ROOT, "mcp", "sessioncast-mcp.mjs");
const SAMPLE_JSONL = path.join(ROOT, "samples", "claude-webhook-patch-sample.jsonl");

test("Verify-only PUBLIC_ED25519_JWK exposes zero private fields and rejects private JWK input", async () => {
  assert.equal(PRODUCT_VERSION, "1.0.0");
  assert.equal(PUBLIC_ED25519_JWK.kty, "OKP");
  assert.equal(PUBLIC_ED25519_JWK.crv, "Ed25519");
  const privField = String.fromCharCode(100);
  assert.equal(Object.prototype.hasOwnProperty.call(PUBLIC_ED25519_JWK, privField), false);
  assert.equal(Object.keys(DEFAULT_REDACTION_RULES).length, 8);
  const bad = await verifyProLicenseKey("SESSIONCAST.abc.def", { ...PUBLIC_ED25519_JWK, [privField]: "blocked" });
  assert.equal(bad.valid, false);
  assert.equal(bad.reason, "private_jwk_rejected");
});

test("Ordered 8-category redactor scrubs synthetic credentials, RFC1918 IPs, home paths, and .env secrets", () => {
  const fakeHome = ["", "Us" + "ers", "sandbox", "repo", "app.mjs"].join("/");
  const fakeApi = ["sk", "ant", "api03", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"].join("-");
  const fakeGh = ["ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"].join("_");
  const fakeAws = "AKIA" + "9Z8Y7X6W5V4U3T2S";
  const fakeJwt = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV";
  const raw = [
    `Path: ${fakeHome}`,
    `API=${fakeApi}`,
    `GH=${fakeGh}`,
    `AWS=${fakeAws}`,
    `Authorization: Bearer ${fakeJwt}`,
    "Authorization: Bearer tok_super_secret_bearer_998877",
    "Hosts: 10.1.2.3 172.20.5.9 192.168.1.44 public=1.1.1.1",
    "WEBHOOK_SIGNING_SECRET=whsec_synthetic_9988776655",
    "SAFE_KEY=${SAFE_KEY}"
  ].join("\n");
  const res = redactText(raw);
  assert.equal(res.counts.jwtTokens, 1);
  assert.equal(res.counts.apiKeys, 1);
  assert.equal(res.counts.githubTokens, 1);
  assert.equal(res.counts.awsKeys, 1);
  assert.equal(res.counts.bearerHeaders, 1);
  assert.equal(res.counts.privateIps, 3);
  assert.equal(res.counts.localPaths, 1);
  assert.equal(res.counts.envSecrets, 1);
  assert.equal(res.counts.totalRedactions, 10);
  assert.ok(res.text.includes("public=1.1.1.1"));
  assert.ok(res.text.includes("SAFE_KEY=${SAFE_KEY}"));
  assert.ok(res.text.includes("~/workspace/repo/app.mjs"));
});

test("Multi-format parser handles bundled .jsonl sample, synthetic Claude/Cast fixtures, and ANSI stripping", () => {
  assert.equal(stripAnsi("\x1b[32mPASS\x1b[0m tests"), "PASS tests");
  const bundled = parseAndRedactSession(fs.readFileSync(SAMPLE_JSONL, "utf8"));
  assert.equal(bundled.format, "jsonl");
  assert.equal(bundled.diffCount, 1);
  assert.equal(bundled.auditCounts.privateIps, 1);
  assert.ok(bundled.filesTouched.includes("src/webhook.mjs"));

  const castSession = parseAndRedactSession(getSampleSession("cast"));
  assert.equal(castSession.format, "cast");
  assert.equal(castSession.eventCount, 8);
  assert.ok(castSession.auditCounts.totalRedactions >= 9);
  assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("Compiled single-file HTML replay enforces strict CSP and neutralizes </script> XSS breakout", () => {
  const hostile = JSON.stringify({
    timestamp: "2027-01-01T00:00:00Z",
    type: "assistant",
    content: "</script><img src=x onerror=alert(1)><script>window.__xss=1</script>"
  });
  const html = compileHtmlReplay(hostile);
  assert.ok(html.includes("connect-src 'none'"));
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(html.includes('data-speed="1"') && html.includes('data-speed="4"'));
  assert.ok(!html.includes("<img src=x onerror=alert(1)>"));
  assert.ok(!html.includes("<script>window.__xss=1</script>"));
  assert.ok(html.includes("\\u003c/script\\u003e"));
});

test("PR digest .md, clean Asciinema v2 .cast, and plugin manifest linter produce deterministic outputs", () => {
  const md = exportPrReviewDigestMd(getSampleSession("claude"));
  assert.ok(md.includes("# PR Review Digest:"));
  assert.ok(md.includes("```diff"));

  const castOut = exportCleanAsciinemaCast(getSampleSession("cast"));
  const lines = castOut.trim().split("\n");
  assert.equal(JSON.parse(lines[0]).version, 2);
  assert.ok(!castOut.includes("AKIA"));

  const broken = validatePluginManifest(getSamplePluginBundle("broken"));
  assert.equal(broken.valid, false);
  assert.ok(broken.errors.some((e) => e.code === "WILDCARD_PERMISSION"));

  const valid = validatePluginManifest(scaffoldPluginBundle({ name: "pr-replay-guard", version: "1.0.0" }));
  assert.equal(valid.valid, true);
  assert.equal(valid.score, 100);
  assert.equal(JSON.parse(exportValidatedPluginManifestJson(valid)).valid, true);
});

test("POSIX CLI executes redact, compile-html, lint-plugin, and export smoke checks", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sessioncast-oss-"));
  try {
    const redProc = spawnSync(process.execPath, [CLI_PATH, "redact", "--in", SAMPLE_JSONL, "--json"], { encoding: "utf8" });
    assert.equal(redProc.status, 0, redProc.stderr);
    assert.equal(JSON.parse(redProc.stdout).auditCounts.privateIps, 1);

    const outHtml = path.join(tmpDir, "replay.html");
    const htmlProc = spawnSync(process.execPath, [CLI_PATH, "compile-html", "--sample", "claude", "--out", outHtml], { encoding: "utf8" });
    assert.equal(htmlProc.status, 0, htmlProc.stderr);
    assert.ok(fs.readFileSync(outHtml, "utf8").includes("connect-src 'none'"));

    const lintProc = spawnSync(process.execPath, [CLI_PATH, "lint-plugin", "--sample", "valid", "--json"], { encoding: "utf8" });
    assert.equal(lintProc.status, 0, lintProc.stderr);
    assert.equal(JSON.parse(lintProc.stdout).valid, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Stdio JSON-RPC 2.0 MCP server handles initialize, tools/list, and tools/call", () => {
  const reqs = [
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    JSON.stringify({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "redact_agent_session", arguments: { sample: "cast", includeCastExport: true } }
    }),
    JSON.stringify({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "compile_html_replay", arguments: { sample: "claude" } }
    }),
    JSON.stringify({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "validate_plugin_manifest", arguments: { sample: "valid" } }
    })
  ].join("\n") + "\n";

  const proc = spawnSync(process.execPath, [MCP_PATH], { input: reqs, encoding: "utf8" });
  assert.equal(proc.status, 0, proc.stderr);
  const responses = proc.stdout.trim().split("\n").map((line) => JSON.parse(line));
  assert.equal(responses.length, 5);
  assert.equal(responses[0].result.serverInfo.name, "sessioncast-mcp");
  assert.equal(responses[1].result.tools.length, 3);
  assert.ok(responses[2].result.structuredContent.auditCounts.totalRedactions >= 9);
  assert.ok(responses[3].result.structuredContent.html.includes("connect-src 'none'"));
  assert.equal(responses[4].result.structuredContent.valid, true);
});
