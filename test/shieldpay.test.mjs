import test from "node:test";
import assert from "node:assert/strict";
import { ShieldPayEngine } from "../src/shieldPayEngine.mjs";
import { createAppServer } from "../src/server.mjs";
import { MAX_BATCH } from "@0xbow/privacy-pools-v2-sdk/batch-fee";
import { CANONICAL_ANNOUNCER_ADDRESS } from "@0xbow/privacy-pools-v2-sdk/stealth";

test("1. Full Privacy Pools v2 E2E: Poseidon commitment, LeanIMT ASP proof, Ragequit, ERC-5564 stealth batch & view-tag key recovery", async () => {
  const engine = new ShieldPayEngine();
  await engine.init();
  const run = engine.createRun();

  // Step 1: Clean deposit (3.5 BNB) + Flagged deposit (0.5 BNB)
  const clean = await engine.shieldDeposit(run.runId, { amountBnb: 3.5, isFlaggedSource: false });
  assert.equal(clean.note.stateProofVerified, true);
  assert.ok(clean.note.commitment.startsWith("0x"));
  assert.ok(clean.note.depositCall.data.startsWith("0x"));

  const flagged = await engine.shieldDeposit(run.runId, { amountBnb: 0.5, isFlaggedSource: true });
  assert.equal(flagged.note.aspStatus, "BLOCKED_BY_ASP");

  // Step 2: ASP screening approves clean note & executes Ragequit on blocked note
  const asp = await engine.runAspScreening(run.runId, { triggerRagequitOnBlocked: true });
  assert.equal(asp.approvedCount, 1);
  assert.equal(asp.verifiedProofs[0].verified, true);
  assert.equal(asp.ragequits.length, 1);
  assert.equal(asp.ragequits[0].returnedToDepositor, run.treasuryDepositor);

  // Step 3: Batch stealth payroll across all 3 recipients
  const payouts = [
    { recipientId: run.recipients[0].id, amountBnb: 1.2 },
    { recipientId: run.recipients[1].id, amountBnb: 0.8 },
    { recipientId: run.recipients[2].id, amountBnb: 0.5 },
  ];
  const { batch } = await engine.executeStealthPayroll(run.runId, { payouts });
  assert.equal(batch.itemCount, 3);
  assert.equal(batch.maxBatchLimit, MAX_BATCH);
  assert.equal(batch.items[0].announceCall.to.toLowerCase(), CANONICAL_ANNOUNCER_ADDRESS.toLowerCase());
  assert.ok(Number(batch.totalRelayFeeBnb) > 0);

  // Step 4: Recipient 0 scans all 3 announcements -> matches ONLY their own stealth address & recovers exact keypair
  const { report } = engine.scanRecipientAnnouncements(run.runId, { recipientId: run.recipients[0].id });
  assert.equal(report.totalAnnouncementsScanned, 3);
  assert.equal(report.matchedCount, 1);
  assert.equal(report.rejectedOtherRecipients, 2);
  assert.equal(report.matched[0].exactKeypairMatch, true);
  assert.equal(report.matched[0].privateKeyExposed, false);
});

test("2. Rejects below-minimum deposits (<0.02 BNB), unapproved spending, and >MAX_BATCH payouts", async () => {
  const engine = new ShieldPayEngine();
  await engine.init();
  const run = engine.createRun();

  await assert.rejects(() => engine.shieldDeposit(run.runId, { amountBnb: 0.005 }), /BelowMinDeposit/);
  await assert.rejects(() => engine.shieldDeposit(run.runId, { amountBnb: -1 }), /InvalidAmount/);

  // Deposit without ASP approval -> payroll must reject
  await engine.shieldDeposit(run.runId, { amountBnb: 2.0 });
  await assert.rejects(
    () => engine.executeStealthPayroll(run.runId, { payouts: [{ recipientId: run.recipients[0].id, amountBnb: 1.0 }] }),
    /NoApprovedShieldedFunds/
  );

  // Approve, then try > MAX_BATCH (11 items) -> must reject
  await engine.runAspScreening(run.runId);
  const tooMany = Array.from({ length: MAX_BATCH + 1 }, () => ({
    recipientId: run.recipients[0].id,
    amountBnb: 0.1,
  }));
  await assert.rejects(() => engine.executeStealthPayroll(run.runId, { payouts: tooMany }), /BatchExceedsMax/);
});

test("3. HTTP Server: session isolation (403), strict validation (400), payload limit (413), and new-session rate limit (429)", async () => {
  const server = createAppServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // Health check
    const health = await fetch(`${base}/api/health`).then((r) => r.json());
    assert.equal(health.ok, true);
    assert.equal(health.chainId, 56);

    // Create session A
    const sA = await fetch(`${base}/api/session/state`);
    const cookieA = sA.headers.get("set-cookie").split(";")[0];
    const dataA = await sA.json();
    assert.equal(dataA.ok, true);

    // Unauthenticated deposit against session A's runId -> 403 SessionMismatch
    const unauth = await fetch(`${base}/api/deposit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ runId: dataA.state.runId, amountBnb: 1.0 }),
    });
    assert.equal(unauth.status, 403);

    // Create session B and try to mutate session A's runId -> 403 SessionMismatch
    const sB = await fetch(`${base}/api/session/state`);
    const cookieB = sB.headers.get("set-cookie").split(";")[0];
    const cross = await fetch(`${base}/api/deposit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieB },
      body: JSON.stringify({ runId: dataA.state.runId, amountBnb: 1.0 }),
    });
    assert.equal(cross.status, 403);

    // Invalid amount on own session -> 400
    const badAmt = await fetch(`${base}/api/deposit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({ runId: dataA.state.runId, amountBnb: "abc" }),
    });
    assert.equal(badAmt.status, 400);

    // Oversized body -> 413
    const huge = await fetch(`${base}/api/deposit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: "x".repeat(70_000),
    });
    assert.equal(huge.status, 413);

    // Exceed 5 new sessions / min / IP (we already created 2: A and B; 3 more succeed, 6th returns 429)
    for (let i = 0; i < 3; i++) {
      const r = await fetch(`${base}/api/session/state`);
      assert.equal(r.status, 200);
    }
    const sixth = await fetch(`${base}/api/session/state`);
    assert.equal(sixth.status, 429);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
