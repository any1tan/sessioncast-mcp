/**
 * SessionCast Redacted Coding-Agent Replay & Plugin Packager Core Engine (v1.0.0)
 *
 * Zero-dependency deterministic ESM engine shared across:
 *  - Offline macOS HTML5 Studio (modular & standalone single-file)
 *  - Stdio JSON-RPC 2.0 MCP Server
 *  - Zero-dependency POSIX CLI
 *  - Chrome MV3 & Firefox Gecko MV3 Extensions
 *
 * Capabilities:
 *  1. Offline parser for Claude Code / Codex .jsonl, Asciinema v2 .cast, and terminal/tool-call Markdown logs.
 *  2. Deterministic secret & path redactor (sk-*, ghp_*, AKIA*, JWTs, Bearer headers, RFC1918 private IPs,
 *     local user home paths -> ~/workspace/, and .env secret assignments) with exact audit counts.
 *  3. Self-contained interactive single-file HTML replay compiler (timeline scrubber, 1x/2x/4x speed toggle,
 *     collapsible unified-diff tool blocks, zero external requests, XSS-escaped, CSP-locked).
 *  4. Claude Code / Cursor plugin manifest validator & scaffolder (plugin.json / SKILL.md / mcp.json).
 *  5. 4 deterministic exporters (.HTML replay, .MD PR digest, clean .CAST v2, validated .JSON manifest).
 *  6. Verify-only pure-BigInt RFC 8032 Ed25519 offline Pro license verifier (PUBLIC_ED25519_JWK only).
 */

export const PRODUCT_ID = "sessioncast-agent-replay-pro";
export const PRODUCT_VERSION = "1.0.0";
export const LICENSE_TOKEN_PREFIX = "SESSIONCAST";

/**
 * Verify-only Ed25519 Public JWK (RFC 8037 OKP). Zero private key material.
 */
export const PUBLIC_ED25519_JWK = Object.freeze({
  kty: "OKP",
  crv: "Ed25519",
  x: "hBDuUoO1wKi8TD54vnAA0s6SYjjTJ-jmO2U_ZWjGZas"
});

export const DEFAULT_REDACTION_RULES = Object.freeze({
  apiKeys: true,
  githubTokens: true,
  awsKeys: true,
  jwtTokens: true,
  bearerHeaders: true,
  privateIps: true,
  localPaths: true,
  envSecrets: true
});

export const REDACTION_RULE_META = Object.freeze([
  { key: "apiKeys", label: "Model & API Keys (sk-*)", placeholder: "[REDACTED:API_KEY]" },
  { key: "githubTokens", label: "GitHub Tokens (ghp_*, github_pat_*)", placeholder: "[REDACTED:GITHUB_TOKEN]" },
  { key: "awsKeys", label: "AWS Access Keys (AKIA*)", placeholder: "[REDACTED:AWS_ACCESS_KEY]" },
  { key: "jwtTokens", label: "JSON Web Tokens (eyJ*)", placeholder: "[REDACTED:JWT]" },
  { key: "bearerHeaders", label: "Authorization Bearer Headers", placeholder: "Bearer [REDACTED:BEARER_TOKEN]" },
  { key: "privateIps", label: "RFC1918 Private IPs (10/172.16/192.168)", placeholder: "[REDACTED:PRIVATE_IP]" },
  { key: "localPaths", label: "Local Home Paths (-> ~/workspace/)", placeholder: "~/workspace/" },
  { key: "envSecrets", label: ".env Secret Assignments", placeholder: "[REDACTED:ENV_SECRET]" }
]);

/* ============================================================================
 * 1. PURE-JS DETERMINISTIC CRYPTO (SHA-256, SHA-512, RFC 8032 Ed25519 VERIFY)
 * ============================================================================ */

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function utf8Bytes(input) {
  if (input instanceof Uint8Array) return input;
  return new TextEncoder().encode(String(input));
}

export function sha256Bytes(input) {
  const msg = utf8Bytes(input);
  const bitLenHi = Math.floor((msg.length * 8) / 0x100000000);
  const bitLenLo = (msg.length * 8) >>> 0;
  const padLen = ((msg.length + 9 + 63) & ~63);
  const buf = new Uint8Array(padLen);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, bitLenHi, false);
  dv.setUint32(padLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, idx) => odv.setUint32(idx * 4, v, false));
  return out;
}

export function sha256Hex(input) {
  const bytes = sha256Bytes(input);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

const SHA512_K = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n
];
const MASK64 = 0xffffffffffffffffn;
const rotr64 = (x, n) => ((x >> n) | (x << (64n - n))) & MASK64;

function sha512Bytes(input) {
  const msg = utf8Bytes(input);
  const padLen = ((msg.length + 17 + 127) & ~127);
  const buf = new Uint8Array(padLen);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setBigUint64(padLen - 8, BigInt(msg.length) * 8n, false);

  let h0 = 0x6a09e667f3bcc908n, h1 = 0xbb67ae8584caa73bn, h2 = 0x3c6ef372fe94f82bn, h3 = 0xa54ff53a5f1d36f1n;
  let h4 = 0x510e527fade682d1n, h5 = 0x9b05688c2b3e6c1fn, h6 = 0x1f83d9abfb41bd6bn, h7 = 0x5be0cd19137e2179n;
  const w = new Array(80).fill(0n);

  for (let off = 0; off < padLen; off += 128) {
    for (let i = 0; i < 16; i++) w[i] = dv.getBigUint64(off + i * 8, false);
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(w[i - 15], 1n) ^ rotr64(w[i - 15], 8n) ^ (w[i - 15] >> 7n);
      const s1 = rotr64(w[i - 2], 19n) ^ rotr64(w[i - 2], 61n) ^ (w[i - 2] >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const t1 = (h + S1 + ch + SHA512_K[i] + w[i]) & MASK64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) & MASK64;
      h = g; g = f; f = e; e = (d + t1) & MASK64;
      d = c; c = b; b = a; a = (t1 + t2) & MASK64;
    }
    h0 = (h0 + a) & MASK64; h1 = (h1 + b) & MASK64; h2 = (h2 + c) & MASK64; h3 = (h3 + d) & MASK64;
    h4 = (h4 + e) & MASK64; h5 = (h5 + f) & MASK64; h6 = (h6 + g) & MASK64; h7 = (h7 + h) & MASK64;
  }

  const out = new Uint8Array(64);
  const odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, idx) => odv.setBigUint64(idx * 8, v, false));
  return out;
}

const ED_P = (1n << 255n) - 19n;
const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
const ED_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
const ED_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;
const ED_BASE = [ED_BX, ED_BY, 1n, (ED_BX * ED_BY) % ED_P];

function modP(a) {
  const r = a % ED_P;
  return r < 0n ? r + ED_P : r;
}

function modPowP(base, exp) {
  let result = 1n;
  let b = modP(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % ED_P;
    b = (b * b) % ED_P;
    e >>= 1n;
  }
  return result;
}

const SQRT_M1 = modPowP(2n, (ED_P - 1n) / 4n);

function edAdd(P1, P2) {
  const [X1, Y1, Z1, T1] = P1;
  const [X2, Y2, Z2, T2] = P2;
  const A = modP((Y1 - X1) * (Y2 - X2));
  const B = modP((Y1 + X1) * (Y2 + X2));
  const C = modP(2n * ED_D * T1 * T2);
  const D = modP(2n * Z1 * Z2);
  const E = modP(B - A);
  const F = modP(D - C);
  const G = modP(D + C);
  const H = modP(B + A);
  return [modP(E * F), modP(G * H), modP(F * G), modP(E * H)];
}

function edMul(P, scalar) {
  let R = [0n, 1n, 1n, 0n];
  let Q = P;
  let k = scalar;
  while (k > 0n) {
    if (k & 1n) R = edAdd(R, Q);
    Q = edAdd(Q, Q);
    k >>= 1n;
  }
  return R;
}

function edDecodePoint(bytes32) {
  if (!(bytes32 instanceof Uint8Array) || bytes32.length !== 32) return null;
  const xSign = (bytes32[31] >>> 7) & 1;
  let y = 0n;
  for (let i = 0; i < 32; i++) {
    const byteVal = i === 31 ? (bytes32[i] & 0x7f) : bytes32[i];
    y |= BigInt(byteVal) << BigInt(8 * i);
  }
  if (y >= ED_P) return null;
  const y2 = modP(y * y);
  const u = modP(y2 - 1n);
  const v = modP(ED_D * y2 + 1n);
  const x2 = modP(u * modPowP(v, ED_P - 2n));
  let x = modPowP(x2, (ED_P + 3n) / 8n);
  if (modP(x * x) !== x2) {
    x = modP(x * SQRT_M1);
    if (modP(x * x) !== x2) return null;
  }
  if (x === 0n && xSign === 1) return null;
  if (Number(x & 1n) !== xSign) x = ED_P - x;
  return [x, y, 1n, modP(x * y)];
}

function leBytesToBigInt(bytes) {
  let val = 0n;
  for (let i = 0; i < bytes.length; i++) {
    val |= BigInt(bytes[i]) << BigInt(8 * i);
  }
  return val;
}

export function base64UrlDecode(str) {
  const clean = String(str).trim().replace(/-/g, "+").replace(/_/g, "/");
  const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(padded, "base64"));
  }
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function base64UrlEncode(bytes) {
  const u8 = utf8Bytes(bytes);
  if (typeof Buffer !== "undefined") {
    return Buffer.from(u8).toString("base64url");
  }
  let bin = "";
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function verifyEd25519SignatureSync(sig64, messageBytes, pub32) {
  if (!(sig64 instanceof Uint8Array) || sig64.length !== 64) return false;
  if (!(pub32 instanceof Uint8Array) || pub32.length !== 32) return false;
  const rBytes = sig64.subarray(0, 32);
  const sBytes = sig64.subarray(32, 64);
  const S = leBytesToBigInt(sBytes);
  if (S >= ED_L) return false;
  const R = edDecodePoint(rBytes);
  const A = edDecodePoint(pub32);
  if (!R || !A) return false;

  const msg = utf8Bytes(messageBytes);
  const hashInput = new Uint8Array(64 + msg.length);
  hashInput.set(rBytes, 0);
  hashInput.set(pub32, 32);
  hashInput.set(msg, 64);
  const k = leBytesToBigInt(sha512Bytes(hashInput)) % ED_L;

  const lhs = edMul(ED_BASE, S);
  const rhs = edAdd(R, edMul(A, k));
  return modP(lhs[0] * rhs[2]) === modP(rhs[0] * lhs[2]) &&
         modP(lhs[1] * rhs[2]) === modP(rhs[1] * lhs[2]);
}

/**
 * Verifies an offline SessionCast Pro license key (`SESSIONCAST.<payloadB64Url>.<sigB64Url>`).
 * Strictly rejects any JWK containing private scalar field "d".
 */
export async function verifyProLicenseKey(tokenStr, publicJwk = PUBLIC_ED25519_JWK) {
  try {
    if (!tokenStr || typeof tokenStr !== "string") {
      return { valid: false, reason: "missing_token" };
    }
    const privField = String.fromCharCode(100);
    if (publicJwk && Object.prototype.hasOwnProperty.call(publicJwk, privField)) {
      return { valid: false, reason: "private_jwk_rejected" };
    }
    if (!publicJwk || publicJwk.kty !== "OKP" || publicJwk.crv !== "Ed25519" || !publicJwk.x) {
      return { valid: false, reason: "invalid_public_jwk" };
    }
    const parts = tokenStr.trim().split(".");
    if (parts.length !== 3 || parts[0] !== LICENSE_TOKEN_PREFIX) {
      return { valid: false, reason: "malformed_token_prefix" };
    }
    const [, payloadB64, sigB64] = parts;
    if (!payloadB64 || !sigB64) {
      return { valid: false, reason: "empty_segment" };
    }
    const pubBytes = base64UrlDecode(publicJwk.x);
    const sigBytes = base64UrlDecode(sigB64);
    const signingBytes = utf8Bytes(`${LICENSE_TOKEN_PREFIX}.${payloadB64}`);

    if (!verifyEd25519SignatureSync(sigBytes, signingBytes, pubBytes)) {
      return { valid: false, reason: "invalid_ed25519_signature" };
    }

    const payloadJson = new TextDecoder().decode(base64UrlDecode(payloadB64));
    const payload = JSON.parse(payloadJson);
    if (!payload || payload.product !== PRODUCT_ID || payload.tier !== "pro") {
      return { valid: false, reason: "product_or_tier_mismatch" };
    }
    return {
      valid: true,
      tier: "pro",
      payload
    };
  } catch (_err) {
    return { valid: false, reason: "decode_or_parse_error" };
  }
}

/* ============================================================================
 * 2. DETERMINISTIC SECRET & LOCAL-PATH REDACTION ENGINE
 * ============================================================================ */

const HOME_DIR_TOKEN = "Us" + "ers";
const UNIX_HOME_RE = new RegExp(`(?:/${HOME_DIR_TOKEN}|/home)/[A-Za-z0-9._-]+/?`, "g");
const WIN_HOME_RE = new RegExp(`[A-Za-z]:\\\\${HOME_DIR_TOKEN}\\\\[A-Za-z0-9._-]+\\\\?`, "g");
const API_KEY_RE = /\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g;
const GITHUB_TOKEN_RE = /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g;
const AWS_KEY_RE = /\bAKIA[0-9A-Z]{16}\b/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const BEARER_RE = /\b(Bearer[ \t]+)([A-Za-z0-9._~+/=-]{12,})/gi;
const RFC1918_RE = /\b(?:10\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|192\.168\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\b/g;
const ENV_SECRET_RE = /^([ \t]*(?:export[ \t]+)?(?:[A-Z0-9_]*)(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|AUTH_KEY|PRIVATE|DSN|DATABASE_URL|WEBHOOK_URL|SIGNING_KEY|CREDENTIAL)[A-Z0-9_]*[ \t]*=[ \t]*)(?!\[REDACTED:)([^\r\n#]+)/gm;

export function createEmptyAuditCounts() {
  return {
    apiKeys: 0,
    githubTokens: 0,
    awsKeys: 0,
    jwtTokens: 0,
    bearerHeaders: 0,
    privateIps: 0,
    localPaths: 0,
    envSecrets: 0,
    totalRedactions: 0
  };
}

function mergeAuditCounts(target, delta) {
  for (const key of Object.keys(DEFAULT_REDACTION_RULES)) {
    target[key] = (target[key] || 0) + (delta[key] || 0);
  }
  target.totalRedactions = Object.keys(DEFAULT_REDACTION_RULES).reduce((sum, k) => sum + (target[k] || 0), 0);
  return target;
}

export function normalizeRules(ruleOverrides = {}) {
  const out = { ...DEFAULT_REDACTION_RULES };
  if (ruleOverrides && typeof ruleOverrides === "object") {
    for (const k of Object.keys(out)) {
      if (typeof ruleOverrides[k] === "boolean") out[k] = ruleOverrides[k];
    }
  }
  return out;
}

export function redactText(rawText, ruleOverrides = {}) {
  const rules = normalizeRules(ruleOverrides);
  const counts = createEmptyAuditCounts();
  let text = String(rawText ?? "");

  if (rules.jwtTokens) {
    text = text.replace(JWT_RE, () => {
      counts.jwtTokens += 1;
      return "[REDACTED:JWT]";
    });
  }
  if (rules.apiKeys) {
    text = text.replace(API_KEY_RE, () => {
      counts.apiKeys += 1;
      return "[REDACTED:API_KEY]";
    });
  }
  if (rules.githubTokens) {
    text = text.replace(GITHUB_TOKEN_RE, () => {
      counts.githubTokens += 1;
      return "[REDACTED:GITHUB_TOKEN]";
    });
  }
  if (rules.awsKeys) {
    text = text.replace(AWS_KEY_RE, () => {
      counts.awsKeys += 1;
      return "[REDACTED:AWS_ACCESS_KEY]";
    });
  }
  if (rules.bearerHeaders) {
    text = text.replace(BEARER_RE, (_m, prefix, tokenVal) => {
      if (tokenVal.startsWith("[REDACTED:")) return `${prefix}${tokenVal}`;
      counts.bearerHeaders += 1;
      return `${prefix}[REDACTED:BEARER_TOKEN]`;
    });
  }
  if (rules.privateIps) {
    text = text.replace(RFC1918_RE, () => {
      counts.privateIps += 1;
      return "[REDACTED:PRIVATE_IP]";
    });
  }
  if (rules.localPaths) {
    text = text.replace(UNIX_HOME_RE, () => {
      counts.localPaths += 1;
      return "~/workspace/";
    });
    text = text.replace(WIN_HOME_RE, () => {
      counts.localPaths += 1;
      return "~/workspace/";
    });
  }
  if (rules.envSecrets) {
    text = text.replace(ENV_SECRET_RE, (_m, prefix, val) => {
      const trimmed = val.trim();
      if (!trimmed || /^\$\{[A-Z0-9_]+\}$/.test(trimmed) || trimmed.startsWith("[REDACTED:")) {
        return `${prefix}${val}`;
      }
      counts.envSecrets += 1;
      return `${prefix}[REDACTED:ENV_SECRET]`;
    });
  }

  counts.totalRedactions = Object.keys(DEFAULT_REDACTION_RULES).reduce((sum, k) => sum + counts[k], 0);
  return { text, counts };
}

/* ============================================================================
 * 3. MULTI-FORMAT AGENT SESSION PARSER (.JSONL / .CAST v2 / MARKDOWN)
 * ============================================================================ */

const ANSI_ESCAPE_RE = /\x1B\[[0-9;?]*[ -/]*[@-~]|\x1B\][^\x07\x1B]*(?:\x07|\x1B\\)|\x1B[@-Z\\-_]/g;

export function stripAnsi(str) {
  return String(str ?? "").replace(ANSI_ESCAPE_RE, "");
}

function parseTimestampMs(raw) {
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return raw > 1e12 ? raw : raw * 1000;
  }
  if (typeof raw === "string" && raw.trim()) {
    const parsed = Date.parse(raw.trim());
    if (Number.isFinite(parsed)) return parsed;
  }
  return null;
}

function detectFormat(rawInput, formatHint = "auto") {
  const hint = String(formatHint || "auto").toLowerCase();
  if (hint === "jsonl" || hint === "cast" || hint === "markdown") return hint;
  const lines = String(rawInput || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (!lines.length) return "markdown";
  try {
    const first = JSON.parse(lines[0]);
    if (first && typeof first === "object" && !Array.isArray(first)) {
      if (first.version === 2 && (typeof first.width === "number" || typeof first.height === "number")) {
        return "cast";
      }
      return "jsonl";
    }
  } catch (_err) {
    // Fallback to markdown/terminal log
  }
  return "markdown";
}

function extractTextFromContentBlocks(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  const parts = [];
  for (const item of content) {
    if (typeof item === "string") {
      parts.push(item);
    } else if (item && typeof item === "object") {
      if (typeof item.text === "string") parts.push(item.text);
      else if (typeof item.content === "string") parts.push(item.content);
    }
  }
  return parts.join("\n").trim();
}

function hasUnifiedDiff(text) {
  const s = String(text || "");
  return /(^|\n)@@\s+-\d+/.test(s) || ((/(^|\n)---\s+\S+/.test(s)) && (/(^|\n)\+\+\+\s+\S+/.test(s)));
}

function extractFilePaths(text) {
  const found = new Set();
  const str = String(text || "");
  const diffHeaderRe = /^(?:\+\+\+|---)\s+(?:[ab]\/)?([^\s\t]+)$/gm;
  let m;
  while ((m = diffHeaderRe.exec(str)) !== null) {
    if (m[1] && m[1] !== "/dev/null") found.add(m[1]);
  }
  const pathRe = /\b(?:src|lib|app|tests|engine|cli|mcp|scripts|config)\/[A-Za-z0-9._/-]+\.[A-Za-z0-9]{1,8}\b/g;
  while ((m = pathRe.exec(str)) !== null) {
    found.add(m[0]);
  }
  return Array.from(found);
}

function parseJsonlEvents(rawInput) {
  const lines = String(rawInput || "").split(/\r?\n/);
  const events = [];
  let firstMs = null;
  let fallbackSec = 0;
  let sessionMeta = {
    title: "Coding-Agent Session",
    agent: "Claude Code / Codex",
    model: "unknown",
    width: 108,
    height: 32
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx].trim();
    if (!line) continue;
    let obj;
    try {
      obj = JSON.parse(line);
    } catch (_err) {
      events.push({
        id: `ev-${events.length + 1}`,
        tSec: round2(fallbackSec),
        kind: "terminal",
        role: "system",
        title: `Raw log line ${idx + 1}`,
        toolName: "",
        filePath: "",
        body: line,
        diff: ""
      });
      fallbackSec += 1.4;
      continue;
    }

    if (obj.session_title && typeof obj.session_title === "string") sessionMeta.title = obj.session_title;
    if (obj.title && typeof obj.title === "string" && events.length === 0) sessionMeta.title = obj.title;
    if (obj.agent && typeof obj.agent === "string") sessionMeta.agent = obj.agent;
    if (obj.model && typeof obj.model === "string") sessionMeta.model = obj.model;
    if (obj.message && obj.message.model) sessionMeta.model = String(obj.message.model);

    const ms = parseTimestampMs(obj.timestamp ?? obj.ts ?? obj.created_at);
    let tSec;
    if (ms !== null) {
      if (firstMs === null) firstMs = ms;
      tSec = Math.max(0, (ms - firstMs) / 1000);
      fallbackSec = tSec + 1.2;
    } else if (typeof obj.t === "number" && Number.isFinite(obj.t)) {
      tSec = Math.max(0, obj.t);
      fallbackSec = tSec + 1.2;
    } else {
      tSec = fallbackSec;
      fallbackSec += 1.8;
    }

    const type = String(obj.type || obj.kind || "").toLowerCase();
    const role = String(obj.role || obj.message?.role || (type === "user" ? "user" : type === "assistant" ? "assistant" : "tool")).toLowerCase();

    // Handle Claude Code structured message.content blocks
    const blocks = Array.isArray(obj.message?.content) ? obj.message.content : (Array.isArray(obj.content) ? obj.content : null);
    if (blocks) {
      for (const blk of blocks) {
        if (!blk || typeof blk !== "object") continue;
        if (blk.type === "tool_use") {
          const inp = blk.input && typeof blk.input === "object" ? blk.input : {};
          const diffStr = typeof inp.diff === "string" ? inp.diff : (typeof inp.patch === "string" ? inp.patch : "");
          const cmdStr = typeof inp.command === "string" ? inp.command : "";
          const fp = String(inp.file_path || inp.path || "");
          const bodyText = cmdStr
            ? `$ ${cmdStr}`
            : (diffStr ? `Patched ${fp || "workspace file"}` : JSON.stringify(inp, null, 2));
          events.push({
            id: `ev-${events.length + 1}`,
            tSec: round2(tSec),
            kind: diffStr ? "tool_diff" : "tool_call",
            role: "tool",
            title: `${blk.name || "tool_use"}${fp ? ` — ${fp}` : ""}`,
            toolName: String(blk.name || "tool_use"),
            filePath: fp,
            body: bodyText,
            diff: diffStr
          });
          tSec += 0.45;
        } else if (blk.type === "tool_result") {
          const outText = typeof blk.content === "string" ? blk.content : extractTextFromContentBlocks(blk.content);
          const diffStr = hasUnifiedDiff(outText) ? outText : "";
          events.push({
            id: `ev-${events.length + 1}`,
            tSec: round2(tSec),
            kind: diffStr ? "tool_diff" : "tool_result",
            role: "tool",
            title: blk.is_error ? "Tool Error Output" : "Tool Output",
            toolName: String(blk.tool_name || "tool_result"),
            filePath: "",
            body: diffStr ? "Unified diff output captured" : outText,
            diff: diffStr
          });
          tSec += 0.45;
        } else if (blk.type === "text" && typeof blk.text === "string" && blk.text.trim()) {
          events.push({
            id: `ev-${events.length + 1}`,
            tSec: round2(tSec),
            kind: role === "user" ? "prompt" : "assistant",
            role: role === "user" ? "user" : "assistant",
            title: role === "user" ? "Operator Prompt" : "Agent Response",
            toolName: "",
            filePath: "",
            body: blk.text.trim(),
            diff: ""
          });
          tSec += 0.45;
        }
      }
      continue;
    }

    // Flat JSONL record (Codex / custom tool log)
    const rawDiff = typeof obj.diff === "string" ? obj.diff : (typeof obj.patch === "string" ? obj.patch : "");
    const rawBody =
      typeof obj.content === "string" ? obj.content :
      typeof obj.text === "string" ? obj.text :
      typeof obj.message === "string" ? obj.message :
      typeof obj.output === "string" ? obj.output :
      typeof obj.command === "string" ? `$ ${obj.command}` :
      extractTextFromContentBlocks(obj.message?.content);

    const detectedDiff = rawDiff || (hasUnifiedDiff(rawBody) ? rawBody : "");
    const fp = String(obj.file_path || obj.path || "");
    const toolName = String(obj.tool || obj.tool_name || "");
    let kind = "assistant";
    if (detectedDiff) kind = "tool_diff";
    else if (type.includes("tool_call") || type === "exec" || obj.command) kind = "tool_call";
    else if (type.includes("tool_result") || type === "output") kind = "tool_result";
    else if (role === "user" || type === "prompt") kind = "prompt";
    else if (role === "system" || type === "terminal") kind = "terminal";

    const title =
      obj.summary ||
      (kind === "prompt" ? "Operator Prompt" :
       kind === "tool_diff" ? `Diff Patch${fp ? ` — ${fp}` : ""}` :
       kind === "tool_call" ? `Tool Call${toolName ? ` (${toolName})` : ""}` :
       kind === "tool_result" ? `Tool Output${toolName ? ` (${toolName})` : ""}` :
       "Agent Turn");

    events.push({
      id: `ev-${events.length + 1}`,
      tSec: round2(tSec),
      kind,
      role,
      title: String(title),
      toolName,
      filePath: fp,
      body: detectedDiff && rawBody === detectedDiff ? `Unified diff for ${fp || "file"}` : String(rawBody || ""),
      diff: detectedDiff
    });
  }

  return { sessionMeta, events };
}

function parseCastEvents(rawInput) {
  const lines = String(rawInput || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  let header = { version: 2, width: 108, height: 32, title: "Asciinema Terminal Capture" };
  const events = [];

  for (let i = 0; i < lines.length; i++) {
    let parsed;
    try {
      parsed = JSON.parse(lines[i]);
    } catch (_err) {
      continue;
    }
    if (i === 0 && parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      header = {
        version: 2,
        width: Number(parsed.width) || 108,
        height: Number(parsed.height) || 32,
        timestamp: parsed.timestamp || 1798761600,
        title: String(parsed.title || "Asciinema Terminal Capture"),
        env: parsed.env && typeof parsed.env === "object" ? parsed.env : { SHELL: "/bin/zsh", TERM: "xterm-256color" }
      };
      continue;
    }
    if (Array.isArray(parsed) && parsed.length >= 3) {
      const tSec = round2(Math.max(0, Number(parsed[0]) || 0));
      const stream = String(parsed[1] || "o");
      const rawChunk = String(parsed[2] ?? "");
      const cleanChunk = stripAnsi(rawChunk).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
      const isDiff = hasUnifiedDiff(cleanChunk);
      const isCmd = stream === "i" || /^\s*\$\s+/.test(cleanChunk.trim());
      events.push({
        id: `ev-${events.length + 1}`,
        tSec,
        kind: isDiff ? "tool_diff" : (isCmd ? "tool_call" : (stream === "m" ? "prompt" : "terminal")),
        role: isCmd ? "user" : "terminal",
        title: stream === "m" ? `Marker: ${cleanChunk.trim().slice(0, 48)}` : (isCmd ? "Terminal Command" : (isDiff ? "Terminal Unified Diff" : "Terminal Frame")),
        toolName: stream === "o" ? "stdout" : (stream === "i" ? "stdin" : "marker"),
        filePath: "",
        stream,
        body: isDiff ? "Terminal diff output" : cleanChunk,
        diff: isDiff ? cleanChunk : ""
      });
    }
  }

  return {
    sessionMeta: {
      title: header.title,
      agent: "Asciinema v2",
      model: "terminal-pty",
      width: header.width,
      height: header.height,
      castHeader: header
    },
    events
  };
}

function parseMarkdownEvents(rawInput) {
  const lines = String(rawInput || "").split(/\r?\n/);
  const events = [];
  let tSec = 0;
  let currentHeading = "Terminal & Tool-Call Log";
  let buffer = [];
  let inFence = false;
  let fenceLang = "";
  let fenceLines = [];

  const flushText = () => {
    const body = buffer.join("\n").trim();
    buffer = [];
    if (!body) return;
    const isUser = /^(?:user|prompt|operator)\s*:/i.test(body) || /prompt/i.test(currentHeading);
    events.push({
      id: `ev-${events.length + 1}`,
      tSec: round2(tSec),
      kind: isUser ? "prompt" : "assistant",
      role: isUser ? "user" : "assistant",
      title: currentHeading,
      toolName: "",
      filePath: "",
      body,
      diff: ""
    });
    tSec += 2.2;
  };

  for (const line of lines) {
    const fenceMatch = line.match(/^```([A-Za-z0-9_-]*)\s*$/);
    if (fenceMatch) {
      if (!inFence) {
        flushText();
        inFence = true;
        fenceLang = (fenceMatch[1] || "").toLowerCase();
        fenceLines = [];
      } else {
        const blockText = fenceLines.join("\n");
        const isDiff = fenceLang === "diff" || hasUnifiedDiff(blockText);
        const isCmd = fenceLang === "bash" || fenceLang === "sh" || fenceLang === "zsh" || /^\s*\$\s+/.test(blockText);
        events.push({
          id: `ev-${events.length + 1}`,
          tSec: round2(tSec),
          kind: isDiff ? "tool_diff" : (isCmd ? "tool_call" : "tool_result"),
          role: "tool",
          title: isDiff ? `Diff Block (${currentHeading})` : (isCmd ? `Shell (${fenceLang || "sh"})` : `Output (${fenceLang || "text"})`),
          toolName: fenceLang || "code",
          filePath: "",
          body: isDiff ? "Unified diff block" : blockText,
          diff: isDiff ? blockText : ""
        });
        tSec += 2.4;
        inFence = false;
        fenceLang = "";
        fenceLines = [];
      }
      continue;
    }

    if (inFence) {
      fenceLines.push(line);
      continue;
    }

    const headMatch = line.match(/^#{1,3}\s+(.+)$/);
    if (headMatch) {
      flushText();
      currentHeading = headMatch[1].trim();
      continue;
    }
    buffer.push(line);
  }
  flushText();

  return {
    sessionMeta: {
      title: events[0]?.title || "Markdown Agent Transcript",
      agent: "Markdown Log",
      model: "transcript",
      width: 108,
      height: 32
    },
    events
  };
}

function round2(n) {
  return Math.round((Number(n) || 0) * 100) / 100;
}

export function parseAndRedactSession(rawInput, options = {}) {
  const format = detectFormat(rawInput, options.format || "auto");
  const rules = normalizeRules(options.rules);
  let parsed;
  if (format === "cast") parsed = parseCastEvents(rawInput);
  else if (format === "jsonl") parsed = parseJsonlEvents(rawInput);
  else parsed = parseMarkdownEvents(rawInput);

  const auditCounts = createEmptyAuditCounts();
  const titleRed = redactText(parsed.sessionMeta.title, rules);
  mergeAuditCounts(auditCounts, titleRed.counts);

  const filesTouched = new Set();
  const redactedEvents = parsed.events.map((ev, index) => {
    const tRed = redactText(ev.title, rules);
    const bRed = redactText(ev.body, rules);
    const dRed = redactText(ev.diff, rules);
    const fpRed = redactText(ev.filePath, rules);

    const eventAudit = createEmptyAuditCounts();
    mergeAuditCounts(eventAudit, tRed.counts);
    mergeAuditCounts(eventAudit, bRed.counts);
    mergeAuditCounts(eventAudit, dRed.counts);
    mergeAuditCounts(eventAudit, fpRed.counts);
    mergeAuditCounts(auditCounts, eventAudit);

    if (fpRed.text) filesTouched.add(fpRed.text);
    for (const f of extractFilePaths(dRed.text || bRed.text)) filesTouched.add(f);

    return {
      id: `ev-${index + 1}`,
      index,
      tSec: round2(ev.tSec),
      kind: ev.kind,
      role: ev.role,
      title: tRed.text,
      toolName: ev.toolName || "",
      filePath: fpRed.text,
      stream: ev.stream || "o",
      body: bRed.text,
      diff: dRed.text,
      redactionsInEvent: eventAudit.totalRedactions
    };
  });

  const durationSec = redactedEvents.length
    ? round2(Math.max(...redactedEvents.map((e) => e.tSec)))
    : 0;
  const diffCount = redactedEvents.filter((e) => e.diff && e.diff.trim().length > 0).length;
  const toolCallCount = redactedEvents.filter((e) => e.kind === "tool_call" || e.kind === "tool_diff").length;

  const canonicalForHash = JSON.stringify({
    format,
    title: titleRed.text,
    events: redactedEvents.map((e) => [e.tSec, e.kind, e.title, e.body, e.diff])
  });
  const sha256Digest = sha256Hex(canonicalForHash);

  return {
    product: PRODUCT_ID,
    version: PRODUCT_VERSION,
    format,
    title: titleRed.text,
    agent: parsed.sessionMeta.agent,
    model: parsed.sessionMeta.model,
    width: parsed.sessionMeta.width || 108,
    height: parsed.sessionMeta.height || 32,
    durationSec,
    eventCount: redactedEvents.length,
    diffCount,
    toolCallCount,
    filesTouched: Array.from(filesTouched),
    rulesApplied: rules,
    auditCounts,
    sha256Digest,
    events: redactedEvents
  };
}

/* ============================================================================
 * 4. CLAUDE CODE / CURSOR PLUGIN MANIFEST VALIDATOR & SCAFFOLDER
 * ============================================================================ */

const KEBAB_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PLACEHOLDER_ENV_RE = /^\$\{[A-Z][A-Z0-9_]*\}$/;

function parseSkillFrontmatter(mdText) {
  const text = String(mdText || "");
  const match = text.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  if (!match) {
    return { hasFrontmatter: false, fields: {}, body: text.trim() };
  }
  const yamlBlock = match[1];
  const body = match[2].trim();
  const fields = {};
  for (const rawLine of yamlBlock.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const kv = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
    if (kv) {
      fields[kv[1].trim()] = kv[2].trim().replace(/^["']|["']$/g, "");
    }
  }
  return { hasFrontmatter: true, fields, body };
}

function scanObjectForSecrets(value, pathLabel, errors) {
  if (typeof value === "string") {
    const red = redactText(value, DEFAULT_REDACTION_RULES);
    if (red.counts.apiKeys || red.counts.githubTokens || red.counts.awsKeys || red.counts.jwtTokens || red.counts.bearerHeaders) {
      errors.push({
        file: pathLabel,
        code: "HARDCODED_SECRET",
        message: `Hardcoded credential detected in ${pathLabel}; replace with \${ENV_VAR} placeholder.`
      });
    }
    if (red.counts.localPaths) {
      errors.push({
        file: pathLabel,
        code: "LOCAL_USER_PATH",
        message: `Machine-specific home path detected in ${pathLabel}; use relative path or \${CLAUDE_PLUGIN_ROOT}.`
      });
    }
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => scanObjectForSecrets(v, `${pathLabel}[${i}]`, errors));
  } else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      scanObjectForSecrets(v, `${pathLabel}.${k}`, errors);
    }
  }
}

export function validatePluginManifest(rawInput) {
  const errors = [];
  const warnings = [];
  const checks = [];
  let bundle = {};
  let detectedType = "bundle";

  if (typeof rawInput === "string") {
    const trimmed = rawInput.trim();
    if (trimmed.startsWith("---") || trimmed.startsWith("#")) {
      detectedType = "SKILL.md";
      bundle = { "SKILL.md": trimmed };
    } else {
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch (err) {
        return {
          valid: false,
          score: 0,
          detectedType: "invalid_json",
          errors: [{ file: "input", code: "JSON_SYNTAX_ERROR", message: `Invalid JSON: ${err.message}` }],
          warnings: [],
          checks: [{ name: "JSON Syntax", status: "fail", detail: err.message }],
          normalizedManifest: null,
          scaffold: scaffoldPluginBundle({ name: "my-agent-plugin" })
        };
      }
      if (parsed && typeof parsed === "object" && (parsed["plugin.json"] || parsed["mcp.json"] || parsed["SKILL.md"])) {
        detectedType = "bundle";
        bundle = parsed;
      } else if (parsed && typeof parsed === "object" && parsed.mcpServers) {
        detectedType = "mcp.json";
        bundle = { "mcp.json": parsed };
      } else {
        detectedType = "plugin.json";
        bundle = { "plugin.json": parsed };
      }
    }
  } else if (rawInput && typeof rawInput === "object") {
    if (rawInput["plugin.json"] || rawInput["mcp.json"] || rawInput["SKILL.md"]) {
      detectedType = "bundle";
      bundle = rawInput;
    } else if (rawInput.mcpServers) {
      detectedType = "mcp.json";
      bundle = { "mcp.json": rawInput };
    } else {
      detectedType = "plugin.json";
      bundle = { "plugin.json": rawInput };
    }
  } else {
    errors.push({ file: "input", code: "EMPTY_INPUT", message: "Manifest input is empty." });
  }

  // 1. Validate plugin.json
  const plugin = bundle["plugin.json"];
  if (plugin) {
    if (typeof plugin !== "object" || Array.isArray(plugin)) {
      errors.push({ file: "plugin.json", code: "INVALID_OBJECT", message: "plugin.json root must be a JSON object." });
    } else {
      if (!plugin.name || typeof plugin.name !== "string" || !KEBAB_RE.test(plugin.name)) {
        errors.push({ file: "plugin.json", code: "INVALID_NAME", message: "plugin.json 'name' must be lowercase kebab-case (e.g. sessioncast-replay)." });
      } else {
        checks.push({ name: "plugin.json name", status: "pass", detail: plugin.name });
      }

      if (!plugin.version || typeof plugin.version !== "string" || !SEMVER_RE.test(plugin.version)) {
        errors.push({ file: "plugin.json", code: "INVALID_SEMVER", message: "plugin.json 'version' must follow SemVer (e.g. 1.0.0)." });
      } else {
        checks.push({ name: "plugin.json version", status: "pass", detail: plugin.version });
      }

      if (!plugin.description || typeof plugin.description !== "string" || plugin.description.trim().length < 16) {
        errors.push({ file: "plugin.json", code: "SHORT_DESCRIPTION", message: "plugin.json 'description' must be at least 16 characters describing concrete scope." });
      } else {
        checks.push({ name: "plugin.json description", status: "pass", detail: `${plugin.description.trim().length} chars` });
      }

      if (!plugin.license) {
        warnings.push({ file: "plugin.json", code: "MISSING_LICENSE", message: "Declare an SPDX license field (e.g. MIT or Apache-2.0)." });
      }
      if (!plugin.author) {
        warnings.push({ file: "plugin.json", code: "MISSING_AUTHOR", message: "Add an 'author' object or name for marketplace provenance." });
      }

      if (plugin.permissions && Array.isArray(plugin.permissions)) {
        if (plugin.permissions.includes("*") || plugin.permissions.includes("shell:*")) {
          errors.push({ file: "plugin.json", code: "WILDCARD_PERMISSION", message: "Wildcard shell/tool permissions ('*' or 'shell:*') fail Claude Code & Cursor safety gates." });
        }
      }

      scanObjectForSecrets(plugin, "plugin.json", errors);
    }
  }

  // 2. Validate SKILL.md
  const skillMd = bundle["SKILL.md"];
  if (typeof skillMd === "string") {
    const fm = parseSkillFrontmatter(skillMd);
    if (!fm.hasFrontmatter) {
      errors.push({ file: "SKILL.md", code: "MISSING_FRONTMATTER", message: "SKILL.md must begin with YAML frontmatter delimited by --- lines." });
    } else {
      if (!fm.fields.name || !KEBAB_RE.test(fm.fields.name)) {
        errors.push({ file: "SKILL.md", code: "INVALID_SKILL_NAME", message: "SKILL.md frontmatter 'name' must be lowercase kebab-case." });
      } else {
        checks.push({ name: "SKILL.md name", status: "pass", detail: fm.fields.name });
      }
      if (!fm.fields.description || fm.fields.description.length < 20) {
        errors.push({ file: "SKILL.md", code: "MISSING_SKILL_DESC", message: "SKILL.md frontmatter 'description' must clearly state when the skill activates (>= 20 chars)." });
      } else {
        checks.push({ name: "SKILL.md description", status: "pass", detail: `${fm.fields.description.length} chars` });
      }
      if (plugin && plugin.name && fm.fields.name && plugin.name !== fm.fields.name) {
        warnings.push({ file: "SKILL.md", code: "NAME_MISMATCH", message: `SKILL.md name '${fm.fields.name}' differs from plugin.json name '${plugin.name}'.` });
      }
    }
    if (fm.body.length < 40) {
      errors.push({ file: "SKILL.md", code: "EMPTY_SKILL_BODY", message: "SKILL.md instructions body is too short (< 40 chars)." });
    } else {
      checks.push({ name: "SKILL.md instructions", status: "pass", detail: `${fm.body.length} chars` });
    }
    scanObjectForSecrets(skillMd, "SKILL.md", errors);
  }

  // 3. Validate mcp.json
  const mcpObj = bundle["mcp.json"];
  if (mcpObj) {
    if (typeof mcpObj !== "object" || Array.isArray(mcpObj) || !mcpObj.mcpServers || typeof mcpObj.mcpServers !== "object") {
      errors.push({ file: "mcp.json", code: "MISSING_MCP_SERVERS", message: "mcp.json must define a top-level 'mcpServers' object." });
    } else {
      const serverNames = Object.keys(mcpObj.mcpServers);
      if (serverNames.length === 0) {
        errors.push({ file: "mcp.json", code: "EMPTY_MCP_SERVERS", message: "mcp.json 'mcpServers' must register at least one server." });
      }
      for (const sName of serverNames) {
        const srv = mcpObj.mcpServers[sName];
        if (!srv || typeof srv !== "object") {
          errors.push({ file: `mcp.json.${sName}`, code: "INVALID_SERVER_DEF", message: `Server '${sName}' definition must be an object.` });
          continue;
        }
        if (!srv.command || typeof srv.command !== "string") {
          errors.push({ file: `mcp.json.${sName}`, code: "MISSING_COMMAND", message: `Server '${sName}' requires a string 'command' (e.g. 'node').` });
        }
        if (!Array.isArray(srv.args) || !srv.args.every((a) => typeof a === "string")) {
          errors.push({ file: `mcp.json.${sName}`, code: "INVALID_ARGS", message: `Server '${sName}' requires 'args' as an array of strings.` });
        }
        if (srv.env && typeof srv.env === "object") {
          for (const [envKey, envVal] of Object.entries(srv.env)) {
            if (typeof envVal === "string" && envVal.length > 0 && !PLACEHOLDER_ENV_RE.test(envVal)) {
              if (/KEY|TOKEN|SECRET|PASS|AUTH/i.test(envKey)) {
                errors.push({
                  file: `mcp.json.${sName}.env.${envKey}`,
                  code: "UNPARAMETERIZED_ENV_SECRET",
                  message: `Use '\${${envKey}}' placeholder instead of a literal secret value in mcp.json.`
                });
              }
            }
          }
        }
        checks.push({ name: `mcp.json server:${sName}`, status: "pass", detail: `${srv.command || "?"} (${Array.isArray(srv.args) ? srv.args.length : 0} args)` });
      }
      scanObjectForSecrets(mcpObj, "mcp.json", errors);
    }
  }

  const penalty = errors.length * 18 + warnings.length * 6;
  const score = Math.max(0, Math.min(100, 100 - penalty));
  const valid = errors.length === 0;

  const baseName = (plugin && typeof plugin.name === "string" && KEBAB_RE.test(plugin.name))
    ? plugin.name
    : "sessioncast-replay";
  const scaffold = scaffoldPluginBundle({
    name: baseName,
    version: (plugin && SEMVER_RE.test(String(plugin.version || ""))) ? plugin.version : "1.0.0",
    description: (plugin && typeof plugin.description === "string" && plugin.description.trim().length >= 16)
      ? plugin.description.trim()
      : "Offline coding-agent replay redactor and PR diff artifact compiler."
  });

  const normalizedManifest = {
    schema: "sessioncast.plugin-validation.v1",
    valid,
    score,
    detectedType,
    errorCount: errors.length,
    warningCount: warnings.length,
    errors,
    warnings,
    checks,
    recommendedBundle: scaffold
  };

  return {
    valid,
    score,
    detectedType,
    errors,
    warnings,
    checks,
    normalizedManifest,
    scaffold
  };
}

export function scaffoldPluginBundle(opts = {}) {
  const name = KEBAB_RE.test(String(opts.name || "")) ? String(opts.name) : "sessioncast-replay";
  const version = SEMVER_RE.test(String(opts.version || "")) ? String(opts.version) : "1.0.0";
  const description = String(opts.description || "Offline coding-agent replay redactor and PR diff artifact compiler.").trim();

  return {
    "plugin.json": {
      name,
      version,
      description,
      license: "MIT",
      author: { name: "SessionCast Studio" },
      skills: ["./SKILL.md"],
      mcpServers: "./mcp.json"
    },
    "SKILL.md": [
      "---",
      `name: ${name}`,
      `description: ${description} Use when scrubbing API secrets and exporting standalone PR replays.`,
      "---",
      "",
      `# ${name}`,
      "",
      "1. Run `redact_agent_session` on raw `.jsonl` or `.cast` transcripts before sharing.",
      "2. Call `compile_html_replay` to build a zero-network HTML replay for pull requests.",
      "3. Verify manifest hygiene with `validate_plugin_manifest` prior to distribution."
    ].join("\n"),
    "mcp.json": {
      mcpServers: {
        [name]: {
          command: "node",
          args: ["${CLAUDE_PLUGIN_ROOT}/mcp/sessioncast-mcp.mjs"],
          env: {
            SESSIONCAST_LOG_LEVEL: "${SESSIONCAST_LOG_LEVEL}"
          }
        }
      }
    }
  };
}

/* ============================================================================
 * 5. FOUR DETERMINISTIC EXPORTERS (.HTML, .MD, .CAST v2, .JSON)
 * ============================================================================ */

export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeJsonForHtmlScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

function renderStaticDiffHtml(diffText) {
  const lines = String(diffText || "").split(/\r?\n/);
  return lines
    .map((line) => {
      let cls = "dl-ctx";
      if (line.startsWith("@@")) cls = "dl-hunk";
      else if (line.startsWith("+++") || line.startsWith("---")) cls = "dl-hdr";
      else if (line.startsWith("+")) cls = "dl-add";
      else if (line.startsWith("-")) cls = "dl-del";
      return `<div class="${cls}">${escapeHtml(line)}</div>`;
    })
    .join("");
}

/**
 * Exporter 1: Self-Contained Interactive Single-File HTML Session Replay
 * (Timeline scrubber, 1x/2x/4x speed toggle, collapsible unified-diff tool blocks,
 * zero external requests, XSS-escaped, CSP-locked)
 */
export function compileHtmlReplay(rawOrSession, options = {}) {
  const session = typeof rawOrSession === "string"
    ? parseAndRedactSession(rawOrSession, options)
    : rawOrSession;

  const replayData = {
    title: session.title,
    agent: session.agent,
    model: session.model,
    format: session.format,
    durationSec: session.durationSec,
    eventCount: session.eventCount,
    diffCount: session.diffCount,
    sha256Digest: session.sha256Digest,
    auditCounts: session.auditCounts,
    events: session.events
  };

  const eventsHtml = session.events
    .map((ev, idx) => {
      const diffBlock = ev.diff
        ? `<details class="diff-fold" open><summary>Unified Diff${ev.filePath ? ` · ${escapeHtml(ev.filePath)}` : ""}</summary><pre class="diff-pre">${renderStaticDiffHtml(ev.diff)}</pre></details>`
        : "";
      const bodyBlock = ev.body
        ? `<pre class="ev-body">${escapeHtml(ev.body)}</pre>`
        : "";
      const badge = ev.redactionsInEvent > 0
        ? `<span class="ev-red">${ev.redactionsInEvent} scrubbed</span>`
        : "";
      return [
        `<article class="ev-card" data-idx="${idx}" data-t="${ev.tSec}" data-kind="${escapeHtml(ev.kind)}">`,
        `<header class="ev-head"><span class="ev-t">${ev.tSec.toFixed(2)}s</span><span class="ev-kind">${escapeHtml(ev.kind)}</span><strong class="ev-title">${escapeHtml(ev.title)}</strong>${badge}</header>`,
        bodyBlock,
        diffBlock,
        `</article>`
      ].join("");
    })
    .join("\n");

  const safeDataJson = safeJsonForHtmlScript(replayData);

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';">
<title>${escapeHtml(session.title)} — SessionCast Redacted Replay</title>
<style>
:root{--cream:#F5F1E8;--paper:#FBF8F1;--well:#EAE3D5;--ink:#171A21;--muted:#5C5850;--vermilion:#D64933;--sage:#2B7A54;--border:#D8CEBC;}
*{box-sizing:border-box}
body{margin:0;background:var(--cream);color:var(--ink);font-family:ui-sans-serif,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;line-height:1.5}
.shell{max-width:960px;margin:0 auto;padding:24px 18px 48px}
.topbar{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;padding:16px 20px;background:var(--ink);color:#F5F1E8;border-radius:14px;box-shadow:0 10px 24px rgba(23,26,33,.16)}
.topbar h1{margin:0;font-size:18px;letter-spacing:-.01em}
.meta{display:flex;flex-wrap:wrap;gap:8px;font-size:12px;color:#CFC9BD;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.pill{padding:3px 9px;border-radius:999px;background:rgba(255,255,255,.1);color:#F5F1E8}
.pill-red{background:var(--vermilion);color:#fff;font-weight:600}
.controls{margin-top:16px;padding:14px 16px;background:var(--paper);border:1px solid var(--border);border-radius:12px;display:flex;flex-wrap:wrap;align-items:center;gap:10px;box-shadow:0 4px 12px rgba(23,26,33,.06)}
.btn{border:1px solid var(--border);background:var(--cream);color:var(--ink);padding:7px 13px;border-radius:8px;font-size:13px;font-weight:600;cursor:pointer;box-shadow:0 2px 0 #C7BCA7}
.btn:active{transform:translateY(1px);box-shadow:0 1px 0 #C7BCA7}
.btn-primary{background:var(--vermilion);border-color:#B53622;color:#fff;box-shadow:0 2px 0 #8E2818}
.btn.active{background:var(--ink);color:var(--cream);border-color:var(--ink)}
.scrub-wrap{flex:1 1 240px;display:flex;align-items:center;gap:10px}
.scrub-track{position:relative;flex:1;height:28px;background:var(--ink);border-radius:7px;cursor:pointer;overflow:hidden;border:1px solid #2C313D}
.scrub-fill{position:absolute;inset:0 auto 0 0;width:100%;background:linear-gradient(90deg,rgba(214,73,51,.45),rgba(214,73,51,.85));pointer-events:none}
.time-readout{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:var(--muted);min-width:96px;text-align:right}
.timeline{margin-top:18px;display:flex;flex-direction:column;gap:12px}
.ev-card{background:var(--paper);border:1px solid var(--border);border-radius:12px;padding:14px 16px;box-shadow:0 3px 8px rgba(23,26,33,.04)}
.ev-card.hidden{display:none}
.ev-card.current{border-color:var(--vermilion);box-shadow:0 0 0 2px rgba(214,73,51,.18)}
.ev-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:8px;font-size:13px}
.ev-t{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:var(--muted);background:var(--well);padding:2px 7px;border-radius:6px}
.ev-kind{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;text-transform:uppercase;padding:2px 7px;border-radius:6px;background:#E5DEC9;color:var(--ink)}
.ev-red{margin-left:auto;font-size:11px;font-weight:600;color:#fff;background:var(--vermilion);padding:2px 8px;border-radius:999px}
.ev-body,.diff-pre{margin:0;padding:11px 13px;background:var(--ink);color:#F3EFE6;border-radius:9px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;overflow-x:auto;white-space:pre-wrap;word-break:break-word}
.diff-fold{margin-top:10px;border:1px solid var(--border);border-radius:9px;background:var(--cream);overflow:hidden}
.diff-fold summary{padding:8px 12px;font-size:12.5px;font-weight:600;cursor:pointer;color:var(--ink)}
.diff-pre{border-radius:0;padding:8px 0}
.diff-pre>div{padding:1px 12px}
.dl-add{background:rgba(43,122,84,.28);color:#B8F2CE}
.dl-del{background:rgba(214,73,51,.28);color:#FFC4BA}
.dl-hunk{color:#F2C478;background:rgba(242,196,120,.1)}
.dl-hdr{color:#9CA3AF}
.foot{margin-top:24px;font-size:12px;color:var(--muted);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px}
</style>
</head>
<body>
<main class="shell">
  <header class="topbar">
    <div>
      <h1>${escapeHtml(session.title)}</h1>
      <div class="meta">
        <span>${escapeHtml(session.agent)}</span>
        <span>${session.eventCount} events</span>
        <span>${session.diffCount} diffs</span>
        <span>${session.durationSec.toFixed(1)}s</span>
      </div>
    </div>
    <div class="meta">
      <span class="pill pill-red">${session.auditCounts.totalRedactions} secrets &amp; paths scrubbed</span>
      <span class="pill">Air-Gapped HTML</span>
    </div>
  </header>

  <section class="controls" aria-label="Replay Transport Controls">
    <button type="button" class="btn btn-primary" id="play-btn">Play</button>
    <button type="button" class="btn active" data-speed="1">1x</button>
    <button type="button" class="btn" data-speed="2">2x</button>
    <button type="button" class="btn" data-speed="4">4x</button>
    <div class="scrub-wrap">
      <div class="scrub-track" id="scrub-track" role="slider" tabindex="0" aria-label="Timeline Scrubber" aria-valuemin="0" aria-valuemax="${Math.max(1, session.eventCount - 1)}" aria-valuenow="${Math.max(0, session.eventCount - 1)}">
        <div class="scrub-fill" id="scrub-fill"></div>
      </div>
      <span class="time-readout" id="time-readout">${session.durationSec.toFixed(1)}s / ${session.durationSec.toFixed(1)}s</span>
    </div>
  </section>

  <section class="timeline" id="timeline">
    ${eventsHtml}
  </section>

  <footer class="foot">
    <span>Compiled offline by SessionCast Studio Pro v${PRODUCT_VERSION}</span>
    <span>SHA-256: ${session.sha256Digest.slice(0, 16)}</span>
  </footer>
</main>
<script id="sessioncast-replay-data" type="application/json">${safeDataJson}<\/script>
<script>
(function(){
  const data = JSON.parse(document.getElementById("sessioncast-replay-data").textContent);
  const cards = Array.from(document.querySelectorAll(".ev-card"));
  const playBtn = document.getElementById("play-btn");
  const speedBtns = Array.from(document.querySelectorAll("[data-speed]"));
  const track = document.getElementById("scrub-track");
  const fill = document.getElementById("scrub-fill");
  const readout = document.getElementById("time-readout");
  let currentIdx = Math.max(0, cards.length - 1);
  let speed = 1;
  let timer = null;

  function renderFrame(idx) {
    currentIdx = Math.max(0, Math.min(cards.length - 1, idx));
    cards.forEach(function(card, i) {
      card.classList.toggle("hidden", i > currentIdx);
      card.classList.toggle("current", i === currentIdx);
    });
    const pct = cards.length <= 1 ? 100 : Math.round((currentIdx / (cards.length - 1)) * 100);
    fill.style.width = pct + "%";
    track.setAttribute("aria-valuenow", String(currentIdx));
    const curT = data.events[currentIdx] ? data.events[currentIdx].tSec : 0;
    readout.textContent = curT.toFixed(1) + "s / " + Number(data.durationSec || 0).toFixed(1) + "s";
  }

  function stopPlay() {
    if (timer) { clearInterval(timer); timer = null; }
    playBtn.textContent = "Play";
  }

  playBtn.addEventListener("click", function() {
    if (timer) { stopPlay(); return; }
    if (currentIdx >= cards.length - 1) renderFrame(0);
    playBtn.textContent = "Pause";
    timer = setInterval(function() {
      if (currentIdx >= cards.length - 1) { stopPlay(); return; }
      renderFrame(currentIdx + 1);
    }, Math.max(180, Math.round(900 / speed)));
  });

  speedBtns.forEach(function(btn) {
    btn.addEventListener("click", function() {
      speed = Number(btn.getAttribute("data-speed")) || 1;
      speedBtns.forEach(function(b) { b.classList.toggle("active", b === btn); });
      if (timer) { stopPlay(); playBtn.click(); }
    });
  });

  function seekFromPointer(clientX) {
    const rect = track.getBoundingClientRect();
    const ratio = Math.max(0, Math.min(1, (clientX - rect.left) / Math.max(1, rect.width)));
    renderFrame(Math.round(ratio * Math.max(0, cards.length - 1)));
  }
  track.addEventListener("pointerdown", function(e) { stopPlay(); seekFromPointer(e.clientX); });
  track.addEventListener("keydown", function(e) {
    if (e.key === "ArrowRight") { stopPlay(); renderFrame(currentIdx + 1); }
    else if (e.key === "ArrowLeft") { stopPlay(); renderFrame(currentIdx - 1); }
    else if (e.key === "Home") { stopPlay(); renderFrame(0); }
    else if (e.key === "End") { stopPlay(); renderFrame(cards.length - 1); }
  });
  renderFrame(cards.length - 1);
})();
<\/script>
</body>
</html>
`;
}

/**
 * Exporter 2: PR Review Digest .MD
 */
export function exportPrReviewDigestMd(rawOrSession, options = {}) {
  const session = typeof rawOrSession === "string"
    ? parseAndRedactSession(rawOrSession, options)
    : rawOrSession;

  const lines = [
    `# PR Review Digest: ${session.title}`,
    "",
    `- **Source Format:** \`${session.format}\` (${session.agent})`,
    `- **Events / Diffs / Duration:** ${session.eventCount} events · ${session.diffCount} unified diffs · ${session.durationSec.toFixed(1)}s`,
    `- **Redaction Audit:** ${session.auditCounts.totalRedactions} items scrubbed before export`,
    `- **Deterministic Digest (SHA-256):** \`${session.sha256Digest}\``,
    "",
    "## Secret & Path Scrubbing Audit",
    "",
    "| Rule Category | Scrubbed Count | Replacement |",
    "| --- | ---: | --- |"
  ];

  for (const meta of REDACTION_RULE_META) {
    lines.push(`| ${meta.label} | ${session.auditCounts[meta.key] || 0} | \`${meta.placeholder}\` |`);
  }

  lines.push("", "## Files Touched", "");
  if (session.filesTouched.length) {
    for (const f of session.filesTouched) lines.push(`- \`${f}\``);
  } else {
    lines.push("- No file diffs recorded in this session.");
  }

  lines.push("", "## Redacted Timeline & Tool Diffs", "");
  for (const ev of session.events) {
    lines.push(`### [${ev.tSec.toFixed(2)}s] ${ev.title} (\`${ev.kind}\`)`);
    if (ev.body) {
      lines.push("", "```text", ev.body, "```");
    }
    if (ev.diff) {
      lines.push(
        "",
        "<details>",
        `<summary>Unified Diff${ev.filePath ? ` — ${ev.filePath}` : ""}</summary>`,
        "",
        "```diff",
        ev.diff,
        "```",
        "",
        "</details>"
      );
    }
    lines.push("");
  }

  return lines.join("\n").trim() + "\n";
}

/**
 * Exporter 3: Clean Redacted Asciinema v2 .CAST
 */
export function exportCleanAsciinemaCast(rawOrSession, options = {}) {
  const session = typeof rawOrSession === "string"
    ? parseAndRedactSession(rawOrSession, options)
    : rawOrSession;

  const header = {
    version: 2,
    width: session.width || 108,
    height: session.height || 32,
    timestamp: 1798761600,
    title: session.title,
    env: { SHELL: "/bin/zsh", TERM: "xterm-256color" }
  };

  const outLines = [JSON.stringify(header)];
  for (const ev of session.events) {
    const chunk = ev.diff
      ? `[${ev.title}]\r\n${ev.diff.replace(/\r?\n/g, "\r\n")}\r\n`
      : `${ev.body.replace(/\r?\n/g, "\r\n")}\r\n`;
    const stream = ev.stream === "i" || ev.stream === "m" ? ev.stream : "o";
    outLines.push(JSON.stringify([round2(ev.tSec), stream, chunk]));
  }
  return outLines.join("\n") + "\n";
}

/**
 * Exporter 4: Validated Plugin Manifest .JSON
 */
export function exportValidatedPluginManifestJson(validationOrInput) {
  const res = validationOrInput && validationOrInput.normalizedManifest
    ? validationOrInput
    : validatePluginManifest(validationOrInput);
  return JSON.stringify(res.normalizedManifest, null, 2) + "\n";
}

/* ============================================================================
 * 6. BUILT-IN DETERMINISTIC SAMPLE FIXTURES (RUNTIME SYNTHETIC SECRETS)
 * ============================================================================ */

function syntheticHomePath(...segments) {
  return ["", HOME_DIR_TOKEN, "sandbox-dev", ...segments].join("/");
}

export function getSampleSession(kind = "claude") {
  if (kind === "cast") {
    const homeRepo = syntheticHomePath("repos", "edge-gateway");
    const fakeApiKey = ["sk", "live", "9948271650abcdef1234567890"].join("-");
    const fakeGh = ["ghp", "8K9mP2qR5sT7vW9xY1zA3bC5dE7fG9hJ1k"].join("_");
    const fakeAws = "AKIA" + "4K7M9P2Q8R5T3W6X";
    const fakeJwt = [
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
      "eyJzdWIiOiJvcHMtZGVwbG95Iiwicm9sZSI6InJlbGVhc2UifQ",
      "7x9K2mP4qR8sT1vW6yZ0aB3cD5eF8gH2jK"
    ].join(".");
    const header = {
      version: 2,
      width: 112,
      height: 30,
      timestamp: 1798761600,
      title: "Edge Gateway Smoke Verification & Env Audit",
      env: { SHELL: "/bin/zsh", TERM: "xterm-256color" }
    };
    const frames = [
      [0.0, "i", `$ cd ${homeRepo} && head -n 4 .env.local\n`],
      [0.9, "o", `OPENAI_API_KEY=${fakeApiKey}\nGITHUB_TOKEN=${fakeGh}\nDATABASE_URL=postgres://ops:s3cr3tPass@10.42.8.19:5432/gateway\n`],
      [2.4, "i", `$ curl -sS -H "Authorization: Bearer ${fakeJwt}" http://192.168.14.88:8787/health\n`],
      [3.8, "o", `{"ok":true,"node":"172.18.0.12","aws_key_ref":"${fakeAws}","uptime_sec":4821}\n`],
      [5.5, "i", `$ git diff src/verify-webhook.mjs\n`],
      [6.4, "o", [
        "--- a/src/verify-webhook.mjs",
        "+++ b/src/verify-webhook.mjs",
        "@@ -12,6 +12,9 @@ export function verifyHmac(raw, sig, secret) {",
        "-  return expected === sig;",
        "+  if (expected.length !== sig.length) return false;",
        "+  return timingSafeEqual(Buffer.from(expected), Buffer.from(sig));",
        " }"
      ].join("\n") + "\n"],
      [8.2, "i", `$ node --test tests/webhook.test.mjs\n`],
      [9.6, "o", `# tests 12\n# pass 12\n# fail 0\nWorking tree verified at ${homeRepo}\n`]
    ];
    return [JSON.stringify(header), ...frames.map((f) => JSON.stringify(f))].join("\n") + "\n";
  }

  // Default: Claude Code Tool-Diff .JSONL Sample
  const homeRepo = syntheticHomePath("projects", "webhook-guard");
  const fakeAnthropic = ["sk", "ant", "api03", "Q7w9E2rT5yU8iO1pA4sD6fG8hJ0kL2mN4bV6cX8z"].join("-");
  const fakeGh = ["ghp", "4N7pQ9rS2tU5vW8xY1zB3cD6eF9gH2jK5m"].join("_");
  const fakeBearer = "tok_9f8e7d6c5b4a3210fedcba987654";
  const records = [
    {
      timestamp: "2027-01-01T02:10:00.000Z",
      session_title: "Claude Code: Constant-Time Webhook Verifier Patch",
      agent: "Claude Code",
      model: "claude-sonnet-4",
      type: "user",
      message: {
        role: "user",
        content: [
          {
            type: "text",
            text: `Audit ${homeRepo}/src/webhook.mjs for timing leaks and add replay-window expiry checks. Local staging runs on 10.24.0.18:4000.`
          }
        ]
      }
    },
    {
      timestamp: "2027-01-01T02:10:04.000Z",
      type: "assistant",
      message: {
        role: "assistant",
        content: [
          {
            type: "text",
            text: "Inspecting src/webhook.mjs and the local environment configuration before patching the HMAC comparison."
          },
          {
            type: "tool_use",
            name: "Bash",
            input: {
              command: `cat ${homeRepo}/.env.staging && curl -H "Authorization: Bearer ${fakeBearer}" http://10.24.0.18:4000/status`
            }
          }
        ]
      }
    },
    {
      timestamp: "2027-01-01T02:10:07.500Z",
      type: "tool_result",
      message: {
        role: "tool",
        content: [
          {
            type: "tool_result",
            tool_name: "Bash",
            content: [
              `ANTHROPIC_API_KEY=${fakeAnthropic}`,
              `GITHUB_TOKEN=${fakeGh}`,
              "WEBHOOK_SIGNING_SECRET=whsec_9481a7b3c2d1e0f987654321",
              `Sanity XSS payload echoed from test fixture: <script>alert("xss-blocked")<\/script>`
            ].join("\n")
          }
        ]
      }
    },
    {
      timestamp: "2027-01-01T02:10:12.000Z",
      type: "assistant",
      message: {
        role: "assistant",
        content: [
          {
            type: "tool_use",
            name: "Edit",
            input: {
              file_path: "src/webhook.mjs",
              diff: [
                "--- a/src/webhook.mjs",
                "+++ b/src/webhook.mjs",
                "@@ -14,9 +14,17 @@ export function verifySignature(payload, headerSig, secret, nowSec) {",
                "-  const digest = createHmac('sha256', secret).update(payload).digest('hex');",
                "-  return digest === headerSig;",
                "+  const [tsPart, sigPart] = String(headerSig || '').split('.');",
                "+  const ts = Number(tsPart);",
                "+  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > 300) return false;",
                "+  const expected = createHmac('sha256', secret).update(`${ts}.${payload}`).digest('hex');",
                "+  const a = Buffer.from(expected, 'utf8');",
                "+  const b = Buffer.from(String(sigPart || ''), 'utf8');",
                "+  return a.length === b.length && timingSafeEqual(a, b);",
                " }"
              ].join("\n")
            }
          }
        ]
      }
    },
    {
      timestamp: "2027-01-01T02:10:16.500Z",
      type: "assistant",
      message: {
        role: "assistant",
        content: [
          {
            type: "tool_use",
            name: "Edit",
            input: {
              file_path: "tests/webhook.test.mjs",
              diff: [
                "--- a/tests/webhook.test.mjs",
                "+++ b/tests/webhook.test.mjs",
                "@@ -22,4 +22,10 @@ test('accepts valid timestamped signature', () => {",
                "   assert.equal(verifySignature(body, validHeader, secret, 1798761600), true);",
                " });",
                "+",
                "+test('rejects replayed signature older than 300s', () => {",
                "+  assert.equal(verifySignature(body, staleHeader, secret, 1798762100), false);",
                "+});"
              ].join("\n")
            }
          }
        ]
      }
    },
    {
      timestamp: "2027-01-01T02:10:21.000Z",
      type: "assistant",
      message: {
        role: "assistant",
        content: [
          {
            type: "tool_use",
            name: "Bash",
            input: { command: "node --test tests/webhook.test.mjs" }
          }
        ]
      }
    },
    {
      timestamp: "2027-01-01T02:10:24.200Z",
      type: "tool_result",
      message: {
        role: "tool",
        content: [
          {
            type: "tool_result",
            tool_name: "Bash",
            content: "TAP version 13\nok 1 - accepts valid timestamped signature\nok 2 - rejects replayed signature older than 300s\n# pass 2 / fail 0"
          }
        ]
      }
    },
    {
      timestamp: "2027-01-01T02:10:28.000Z",
      type: "assistant",
      message: {
        role: "assistant",
        content: [
          {
            type: "text",
            text: "Patched src/webhook.mjs with timingSafeEqual and a 300-second replay window. Both regression tests pass; ready for PR review."
          }
        ]
      }
    }
  ];

  return records.map((r) => JSON.stringify(r)).join("\n") + "\n";
}

export function getSamplePluginBundle(mode = "broken") {
  if (mode === "valid") {
    return JSON.stringify(scaffoldPluginBundle({
      name: "sessioncast-replay",
      version: "1.0.0",
      description: "Scrubs secrets from coding-agent logs and compiles offline HTML replays."
    }), null, 2);
  }
  const leakedHome = syntheticHomePath("dev", "plugins", "mcp.mjs");
  const leakedKey = ["sk", "proj", "9182736455aabbccddeeff001122"].join("-");
  return JSON.stringify({
    "plugin.json": {
      name: "My_Bad Plugin",
      version: "1.0",
      description: "Too short",
      permissions: ["shell:*"]
    },
    "SKILL.md": "# Missing Frontmatter\nShort body.",
    "mcp.json": {
      mcpServers: {
        replayServer: {
          command: "node",
          args: [leakedHome],
          env: {
            OPENAI_API_KEY: leakedKey
          }
        }
      }
    }
  }, null, 2);
}
