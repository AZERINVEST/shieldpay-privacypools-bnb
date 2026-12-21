import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { ShieldPayEngine } from "./shieldPayEngine.mjs";
import { getLiveBnbProofSnapshot, BNB_PRIVACY_POOLS_V2 } from "./bnbConfig.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "../public");
const INDEX_HTML = fs.readFileSync(path.join(PUBLIC_DIR, "index.html"), "utf8");
const PORT = Number(process.env.PORT || 3000);
const TRUST_PROXY = Boolean(process.env.RENDER) || process.env.TRUST_PROXY === "1";

const MAX_BODY_BYTES = 64 * 1024;
const MAX_SESSIONS = 100;
const SESSION_COOKIE = "sp_sid";

const KNOWN_ERRORS = new Set([
  "RunNotFound",
  "InvalidAmount",
  "BelowMinDeposit",
  "BelowMinPayout",
  "AssetNotEnabled",
  "AssetNotRelayable",
  "InfeasibleBatchFee",
  "EmptyPayouts",
  "BatchExceedsMax",
  "NoApprovedShieldedFunds",
  "UnknownRecipient",
  "InsufficientShieldedBalance",
  "NoAnnouncementsYet",
  "SessionNoteLimitReached",
  "SessionBatchLimitReached",
]);

const engine = new ShieldPayEngine();
const sessionRuns = new Map(); // sid -> runId (LRU order)
const rateBuckets = new Map(); // key -> { count, resetAt }

function getClientIp(req) {
  if (TRUST_PROXY) {
    const xff = req.headers["x-forwarded-for"];
    if (typeof xff === "string" && xff.trim()) {
      const parts = xff.split(",").map((s) => s.trim()).filter(Boolean);
      if (parts.length > 0) return parts[parts.length - 1];
    }
  }
  return req.socket?.remoteAddress || "127.0.0.1";
}

function checkRateLimit(prefix, ip, limit, windowMs = 60_000) {
  const now = Date.now();
  const key = `${prefix}:${ip}`;
  let b = rateBuckets.get(key);
  if (!b || now > b.resetAt) {
    b = { count: 0, resetAt: now + windowMs };
    rateBuckets.set(key, b);
  }
  b.count += 1;
  if (rateBuckets.size > 2000) {
    for (const [k, v] of rateBuckets) {
      if (now > v.resetAt) rateBuckets.delete(k);
    }
  }
  return b.count <= limit;
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  const out = {};
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const rawVal = part.slice(idx + 1).trim();
      try {
        out[k] = decodeURIComponent(rawVal);
      } catch {
        out[k] = rawVal;
      }
    }
  }
  return out;
}

function touchSession(sid, runId) {
  if (sessionRuns.has(sid)) sessionRuns.delete(sid);
  sessionRuns.set(sid, runId);
  while (sessionRuns.size > MAX_SESSIONS) {
    const oldestSid = sessionRuns.keys().next().value;
    if (oldestSid === undefined) break;
    const oldRunId = sessionRuns.get(oldestSid);
    sessionRuns.delete(oldestSid);
    if (oldRunId) engine.deleteRun(oldRunId);
  }
}

function ensureSession(req, res, { forceNewRun = false } = {}) {
  const cookies = parseCookies(req);
  const existingSid = cookies[SESSION_COOKIE];
  const ip = getClientIp(req);

  if (existingSid && sessionRuns.has(existingSid)) {
    const prevRunId = sessionRuns.get(existingSid);
    if (forceNewRun) {
      engine.deleteRun(prevRunId);
      const fresh = engine.createRun();
      touchSession(existingSid, fresh.runId);
      return { sid: existingSid, runId: fresh.runId, ok: true };
    }
    touchSession(existingSid, prevRunId);
    return { sid: existingSid, runId: prevRunId, ok: true };
  }

  // Cap brand-new session creation to prevent session-table eviction DoS
  if (!checkRateLimit("new_sid", ip, 5, 60_000)) {
    sendJson(res, 429, { ok: false, error: "TooManyNewSessions", message: "Max 5 new demo sessions per minute per IP." });
    return { ok: false };
  }

  const sid = crypto.randomBytes(16).toString("hex");
  const fresh = engine.createRun();
  touchSession(sid, fresh.runId);
  const isHttps = req.headers["x-forwarded-proto"] === "https";
  res.setHeader(
    "Set-Cookie",
    `${SESSION_COOKIE}=${sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400${isHttps ? "; Secure" : ""}`
  );
  return { sid, runId: fresh.runId, ok: true };
}

function requireSession(req, res, bodyRunId) {
  const cookies = parseCookies(req);
  const sid = cookies[SESSION_COOKIE];
  if (!sid || !sessionRuns.has(sid)) {
    sendJson(res, 403, { ok: false, error: "SessionMismatch", message: "Session expired or not initialized. Click 'Reset Session' or reload the page." });
    return null;
  }
  const runId = sessionRuns.get(sid);
  if (bodyRunId && bodyRunId !== runId) {
    sendJson(res, 403, { ok: false, error: "SessionMismatch", message: "Run ID does not belong to your session." });
    return null;
  }
  touchSession(sid, runId);
  return { sid, runId };
}

function setSecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self';"
  );
}

function sendJson(res, status, payload) {
  setSecurityHeaders(res);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const contentLength = Number(req.headers["content-length"] || 0);
    if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
      req.resume();
      return reject(Object.assign(new Error("PayloadTooLarge"), { status: 413 }));
    }
    let total = 0;
    let tooLarge = false;
    const chunks = [];
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (tooLarge) {
        return reject(Object.assign(new Error("PayloadTooLarge"), { status: 413 }));
      }
      if (chunks.length === 0) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return reject(Object.assign(new Error("InvalidJsonBody"), { status: 400 }));
        }
        resolve(parsed);
      } catch {
        reject(Object.assign(new Error("InvalidJsonBody"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

const HONEST_DISCLOSURE = Object.freeze({
  realOnChainAndSdk: [
    "Live read-only BNB Smart Chain Mainnet (chainId 56) telemetry via official @0xbow/privacy-pools-v2-sdk@1.1.0 ASPRegistryInteractor (live ASP root + IPFS CID) and EntrypointInteractor (live PoolVault + native BNB minAmount / maxRelayFee / vettingFeeBPS).",
    "Live 0xbow ASP X25519 public key fetched from https://api-v2.0xbow.io/public-key (validated 32-byte non-zero hex).",
    "Real Privacy Pools v2 NoteComputationService formulas (computeNoteAddressHash, computePrecommitment, computeLabel with CSPRNG depositSecret, computeFullCommitment), X25519 + XChaCha20-Poly1305 AEAD ASP ciphertext (full 0xbow decodeASPCipherText schema including depositSecret & metadata), RLP v2 encrypted NoteData, and LeanIMT Merkle inclusion verification.",
    "Real secp256k1 ERC-5564 stealth address derivation (CSPRNG ephemeral keys), canonical announce() calldata targeting 0x55649e01b5df198d18d95b5cc5051630cfd45564, recipient view-tag scanning, and stealth private key recovery via @0xbow/privacy-pools-v2-sdk/stealth.",
    "Real anti-cherry-pick batch relay fee calculation (MAX_BATCH = 10, honoring live Entrypoint maxRelayFee) via @0xbow/privacy-pools-v2-sdk/batch-fee.",
  ],
  simulatedInDemo: [
    "Interactive #DEMO is a zero-gas session sandbox: no mainnet BNB transactions are broadcast and no user funds move on-chain.",
    "Shielded withdrawals & batch payroll are simulated in session memory (deducting shielded balances while executing real computeBatchFees() and real ERC-5564 announce() calldata); no on-chain relay() withdrawal, Groth16 SNARK proof, or nullifier spend is submitted.",
    "ASP approval & Ragequit are simulated locally on a session LeanIMT (live BSC ASP root is displayed on /proof for telemetry; Ragequit marks blocked demo notes as returned without broadcasting an on-chain ragequit transaction).",
    "Entrypoint depositCall.data carries zeroed placeholder Groth16 proof structs (groth16ProofPlaceholder=true) for ABI inspection only and is not broadcastable as-is.",
    "Demo recipient viewing/spending keys are generated ephemerally in server session memory strictly to demonstrate scanAnnouncement() and deriveStealthPrivateKey(); in production, recipient keys stay 100% client-side in the user's wallet.",
  ],
  privacyBoundary: {
    private: [
      "Link between treasury deposit address and contractor stealth payout addresses (when settled via Privacy Pools v2 relayer in production)",
      "Individual recipient identities and meta-addresses (only one-time stealth addresses + 1-byte view tags appear in ERC-5564 announcements)",
      "Note secrets, deposit secrets, and XChaCha20-Poly1305 encrypted ASP compliance metadata",
    ],
    visibleOnChain: [
      "Treasury deposit amount, token, and timestamp at Entrypoint (0xca1e...F0C3)",
      "The Association Set Provider (0xbow ASP) can decrypt XChaCha20-Poly1305 _aspCiphertext deposit metadata (noteAddressHash, tokenId, value, depositSecret) for compliance screening",
      "Withdrawal amount, one-time stealth address, relayer fee, and ERC-5564 announcement timestamp (all payouts inside one batch share a relay window and are linkable to each other; correlating exact deposit == withdrawal amounts in the same block weakens anonymity)",
      "Ragequit self-custodial exit links back to the original depositor address by design",
    ],
  },
});

export function createAppServer() {
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://localhost");
      const pathname = url.pathname;
      const ip = getClientIp(req);

      if (pathname.startsWith("/api/") && !checkRateLimit("api", ip, 60, 60_000)) {
        return sendJson(res, 429, { ok: false, error: "RateLimited", message: "Too many requests; slow down." });
      }

      if (req.method === "GET" && pathname === "/api/health") {
        return sendJson(res, 200, {
          ok: true,
          service: "shieldpay-privacypools-bnb",
          version: "1.3.0",
          sdk: "@0xbow/privacy-pools-v2-sdk@1.1.0",
          track: "BNB Privacy Hackathon — Privacy Pools v2 ($2,500)",
          chainId: BNB_PRIVACY_POOLS_V2.chainId,
          contracts: BNB_PRIVACY_POOLS_V2.contracts,
          timestamp: new Date().toISOString(),
        });
      }

      if (req.method === "GET" && pathname === "/api/proof") {
        const snapshot = await getLiveBnbProofSnapshot();
        return sendJson(res, 200, {
          ok: true,
          version: "1.3.0",
          sdk: "@0xbow/privacy-pools-v2-sdk@1.1.0",
          liveBnbMainnet: snapshot,
          honestDisclosure: HONEST_DISCLOSURE,
        });
      }

      if (req.method === "GET" && pathname === "/api/session/state") {
        const sess = ensureSession(req, res);
        if (!sess.ok) return;
        return sendJson(res, 200, { ok: true, state: engine.getPublicState(sess.runId) });
      }

      if (req.method === "POST" && pathname === "/api/session/reset") {
        const sess = ensureSession(req, res, { forceNewRun: true });
        if (!sess.ok) return;
        return sendJson(res, 200, { ok: true, state: engine.getPublicState(sess.runId) });
      }

      if (req.method === "POST" && pathname === "/api/deposit") {
        const preSess = requireSession(req, res);
        if (!preSess) return;
        const body = await readJsonBody(req);
        const sess = requireSession(req, res, body.runId);
        if (!sess) return;
        const snap = await getLiveBnbProofSnapshot();
        const result = await engine.shieldDeposit(sess.runId, {
          amountBnb: body.amountBnb,
          aspPublicKey: snap.aspRegistry?.aspPublicKey,
          liveNativeConfig: snap.nativeBnbConfig,
          rpcLive: Boolean(snap.live),
          isFlaggedSource: body.isFlaggedSource === true,
        });
        return sendJson(res, 200, { ok: true, ...result });
      }

      if (req.method === "POST" && pathname === "/api/asp-screen") {
        const preSess = requireSession(req, res);
        if (!preSess) return;
        const body = await readJsonBody(req);
        const sess = requireSession(req, res, body.runId);
        if (!sess) return;
        const result = await engine.runAspScreening(sess.runId, {
          approvePendingClean: body.approvePendingClean !== false,
          triggerRagequitOnBlocked: body.triggerRagequitOnBlocked === true,
        });
        return sendJson(res, 200, { ok: true, ...result });
      }

      if (req.method === "POST" && pathname === "/api/payroll/execute") {
        const preSess = requireSession(req, res);
        if (!preSess) return;
        const body = await readJsonBody(req);
        const sess = requireSession(req, res, body.runId);
        if (!sess) return;
        const snap = await getLiveBnbProofSnapshot();
        const result = await engine.executeStealthPayroll(sess.runId, {
          payouts: body.payouts,
          liveNativeConfig: snap.nativeBnbConfig,
        });
        return sendJson(res, 200, { ok: true, ...result });
      }

      if (req.method === "POST" && pathname === "/api/recipient/scan") {
        const preSess = requireSession(req, res);
        if (!preSess) return;
        const body = await readJsonBody(req);
        const sess = requireSession(req, res, body.runId);
        if (!sess) return;
        const result = engine.scanRecipientAnnouncements(sess.runId, {
          recipientId: body.recipientId,
        });
        return sendJson(res, 200, { ok: true, ...result });
      }

      if (req.method === "GET" && (pathname === "/" || pathname === "/index.html" || pathname === "/proof")) {
        setSecurityHeaders(res);
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
        return res.end(INDEX_HTML);
      }

      return sendJson(res, 404, { ok: false, error: "NotFound" });
    } catch (err) {
      if (err?.status === 413) {
        return sendJson(res, 413, { ok: false, error: "PayloadTooLarge" });
      }
      if (err instanceof TypeError && err.code === "ERR_INVALID_URL") {
        return sendJson(res, 400, { ok: false, error: "BadRequest" });
      }
      const errCode = KNOWN_ERRORS.has(err?.name) ? err.name : KNOWN_ERRORS.has(err?.message) ? err.message : null;
      if (err?.status === 400 || errCode) {
        return sendJson(res, 400, { ok: false, error: errCode || err.message });
      }
      console.error("[shieldpay-server] unexpected error:", err?.name || err);
      return sendJson(res, 500, { ok: false, error: "InternalServerError" });
    }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await engine.init();
  const server = createAppServer();
  server.listen(PORT, () => {
    console.log(`[shieldpay] listening on http://localhost:${PORT} (v1.3.0, SDK @0xbow/privacy-pools-v2-sdk@1.1.0)`);
  });
}
