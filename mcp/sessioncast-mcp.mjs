#!/usr/bin/env node
/**
 * SessionCast Stdio JSON-RPC 2.0 MCP Server (v1.0.0)
 *
 * Exposes 3 offline tools over stdio (supports Content-Length framing and NDJSON):
 *  - redact_agent_session
 *  - compile_html_replay
 *  - validate_plugin_manifest
 */
import {
  PRODUCT_VERSION,
  compileHtmlReplay,
  exportCleanAsciinemaCast,
  exportPrReviewDigestMd,
  exportValidatedPluginManifestJson,
  getSamplePluginBundle,
  getSampleSession,
  parseAndRedactSession,
  validatePluginManifest
} from "../engine/sessioncast_core.mjs";

const SERVER_INFO = {
  name: "sessioncast-mcp",
  version: PRODUCT_VERSION
};

const TOOLS = [
  {
    name: "redact_agent_session",
    description: "Parse and redact a Claude Code/Codex .jsonl, Asciinema v2 .cast, or terminal Markdown session log locally with exact secret and path audit counts.",
    inputSchema: {
      type: "object",
      properties: {
        content: { type: "string", description: "Raw .jsonl, .cast, or markdown session log text (optional if sample is specified)." },
        sample: { type: "string", enum: ["claude", "cast"], description: "Built-in sample session to load when content is omitted." },
        format: { type: "string", enum: ["auto", "jsonl", "cast", "markdown"], default: "auto" },
        rules: { type: "object", description: "Optional boolean overrides for redaction rules." },
        includeCastExport: { type: "boolean", default: false },
        includeMarkdownDigest: { type: "boolean", default: false }
      }
    }
  },
  {
    name: "compile_html_replay",
    description: "Compile a redacted coding-agent session into a self-contained, CSP-locked, XSS-escaped single-file interactive HTML replay with timeline scrubber, 1x/2x/4x speed toggle, and collapsible unified diffs.",
    inputSchema: {
      type: "object",
      properties: {
        content: { type: "string", description: "Raw .jsonl, .cast, or markdown session log text." },
        sample: { type: "string", enum: ["claude", "cast"], description: "Built-in sample session when content is omitted." },
        format: { type: "string", enum: ["auto", "jsonl", "cast", "markdown"], default: "auto" },
        rules: { type: "object", description: "Optional boolean overrides for redaction rules." }
      }
    }
  },
  {
    name: "validate_plugin_manifest",
    description: "Validate and lint a Claude Code / Cursor plugin manifest (plugin.json, SKILL.md, mcp.json, or combined bundle JSON) for schema compliance, hardcoded secrets, wildcard permissions, and local path leaks.",
    inputSchema: {
      type: "object",
      properties: {
        manifest: { type: "string", description: "Raw JSON or SKILL.md text to validate." },
        sample: { type: "string", enum: ["valid", "broken"], description: "Built-in sample plugin bundle when manifest is omitted." }
      }
    }
  }
];

let useContentLengthFraming = false;

function writeMessage(msg) {
  const json = JSON.stringify(msg);
  if (useContentLengthFraming) {
    const byteLen = Buffer.byteLength(json, "utf8");
    process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
  } else {
    process.stdout.write(`${json}\n`);
  }
}

function sendResult(id, result) {
  writeMessage({ jsonrpc: "2.0", id, result });
}

function sendError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  writeMessage({ jsonrpc: "2.0", id, error: err });
}

function handleToolCall(name, args = {}) {
  if (name === "redact_agent_session") {
    const raw = typeof args.content === "string" && args.content.trim()
      ? args.content
      : getSampleSession(args.sample || "claude");
    const session = parseAndRedactSession(raw, {
      format: args.format || "auto",
      rules: args.rules
    });
    const out = {
      format: session.format,
      title: session.title,
      agent: session.agent,
      durationSec: session.durationSec,
      eventCount: session.eventCount,
      diffCount: session.diffCount,
      filesTouched: session.filesTouched,
      auditCounts: session.auditCounts,
      sha256Digest: session.sha256Digest,
      events: session.events
    };
    if (args.includeCastExport) out.cleanCast = exportCleanAsciinemaCast(session);
    if (args.includeMarkdownDigest) out.prDigestMarkdown = exportPrReviewDigestMd(session);
    return {
      content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
      structuredContent: out
    };
  }

  if (name === "compile_html_replay") {
    const raw = typeof args.content === "string" && args.content.trim()
      ? args.content
      : getSampleSession(args.sample || "claude");
    const session = parseAndRedactSession(raw, {
      format: args.format || "auto",
      rules: args.rules
    });
    const html = compileHtmlReplay(session);
    const out = {
      title: session.title,
      format: session.format,
      eventCount: session.eventCount,
      diffCount: session.diffCount,
      totalRedactions: session.auditCounts.totalRedactions,
      sha256Digest: session.sha256Digest,
      htmlBytes: Buffer.byteLength(html, "utf8"),
      html
    };
    return {
      content: [{ type: "text", text: JSON.stringify(out) }],
      structuredContent: out
    };
  }

  if (name === "validate_plugin_manifest") {
    const raw = typeof args.manifest === "string" && args.manifest.trim()
      ? args.manifest
      : getSamplePluginBundle(args.sample || "broken");
    const res = validatePluginManifest(raw);
    const normalizedJson = exportValidatedPluginManifestJson(res);
    return {
      content: [{ type: "text", text: normalizedJson }],
      structuredContent: res.normalizedManifest
    };
  }

  throw Object.assign(new Error(`Unknown tool: ${name}`), { code: -32601 });
}

function dispatchMessage(msg) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
    if (msg && msg.id !== undefined) sendError(msg.id, -32600, "Invalid JSON-RPC 2.0 request");
    return;
  }

  const { id, method, params } = msg;
  const isNotification = id === undefined || id === null;

  if (method === "initialize") {
    const requestedVersion = params?.protocolVersion || "2024-11-05";
    sendResult(id, {
      protocolVersion: requestedVersion,
      capabilities: { tools: {} },
      serverInfo: SERVER_INFO
    });
    return;
  }

  if (method === "notifications/initialized" || method === "initialized") {
    return;
  }

  if (method === "ping") {
    if (!isNotification) sendResult(id, {});
    return;
  }

  if (method === "tools/list") {
    sendResult(id, { tools: TOOLS });
    return;
  }

  if (method === "tools/call") {
    try {
      const toolName = params?.name;
      const toolArgs = params?.arguments || {};
      const result = handleToolCall(toolName, toolArgs);
      sendResult(id, result);
    } catch (err) {
      sendError(id, err.code || -32603, err.message || "Tool execution failed");
    }
    return;
  }

  if (!isNotification) {
    sendError(id, -32601, `Method not found: ${method}`);
  }
}

let buffer = Buffer.alloc(0);

function drainBuffer() {
  while (buffer.length > 0) {
    const textPreview = buffer.toString("utf8", 0, Math.min(buffer.length, 64));
    if (/^Content-Length\s*:/i.test(textPreview)) {
      useContentLengthFraming = true;
      const sepIdx = buffer.indexOf("\r\n\r\n");
      const altSepIdx = sepIdx === -1 ? buffer.indexOf("\n\n") : -1;
      const headerEnd = sepIdx !== -1 ? sepIdx : altSepIdx;
      const sepLen = sepIdx !== -1 ? 4 : 2;
      if (headerEnd === -1) return;

      const headerStr = buffer.subarray(0, headerEnd).toString("utf8");
      const lenMatch = headerStr.match(/Content-Length\s*:\s*(\d+)/i);
      if (!lenMatch) {
        buffer = buffer.subarray(headerEnd + sepLen);
        continue;
      }
      const bodyLen = Number(lenMatch[1]);
      const totalLen = headerEnd + sepLen + bodyLen;
      if (buffer.length < totalLen) return;

      const bodyStr = buffer.subarray(headerEnd + sepLen, totalLen).toString("utf8");
      buffer = buffer.subarray(totalLen);
      try {
        dispatchMessage(JSON.parse(bodyStr));
      } catch (err) {
        sendError(null, -32700, `Parse error: ${err.message}`);
      }
      continue;
    }

    const nlIdx = buffer.indexOf("\n");
    if (nlIdx === -1) return;
    const line = buffer.subarray(0, nlIdx).toString("utf8").trim();
    buffer = buffer.subarray(nlIdx + 1);
    if (!line) continue;
    try {
      dispatchMessage(JSON.parse(line));
    } catch (err) {
      sendError(null, -32700, `Parse error: ${err.message}`);
    }
  }
}

process.stdin.on("data", (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  drainBuffer();
});

process.stdin.on("end", () => {
  if (buffer.length > 0) {
    const rest = buffer.toString("utf8").trim();
    if (rest && rest.startsWith("{")) {
      try {
        dispatchMessage(JSON.parse(rest));
      } catch (_err) {
        // Ignore trailing noise on EOF
      }
    }
  }
});
