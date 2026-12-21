import test from "node:test";
import assert from "node:assert/strict";
import { ShieldPayEngine, parseStrictBnbAmount } from "../src/shieldPayEngine.mjs";
import { createAppServer } from "../src/server.mjs";
import { MAX_BATCH, computeBatchFees } from "@0xbow/privacy-pools-v2-sdk/batch-fee";
import { CANONICAL_ANNOUNCER_ADDRESS } from "@0xbow/privacy-pools-v2-sdk/stealth";
import {
  CryptoService,
  ENTRYPOINT_DEPOSIT_ABI,
  COMMITMENT_LEAF_TAG,
  EvmAddressFieldConverter,
  utils as sdkUtils,
} from "@0xbow/privacy-pools-v2-sdk";
import { decodeFunctionData, toHex } from "viem";
import { NATIVE_BNB_ASSET } from "../src/bnbConfig.mjs";

test("1. Full Privacy Pools v2 E2E: NoteComputationService, AEAD ASP ciphertext, LeanIMT ASP proof, Ragequit, ERC-5564 stealth batch & view-tag key recovery", async () => {
  const engine = new ShieldPayEngine();
  await engine.init();
  const run = engine.createRun();

  const aspKp = new CryptoService().generateEphemeralKeyPair();
  const clean = await engine.shieldDeposit(run.runId, { amountBnb: "3.5", aspPublicKey: aspKp.publicKey, isFlaggedSource: false });
  assert.equal(clean.note.stateProofVerified, true);
  assert.ok(clean.note.commitment.startsWith("0x"));
  assert.ok(clean.note.noteAddressHash.startsWith("0x"));
  assert.equal("nullifierHash" in clean.note, false, "nullifierHash must not be emitted at deposit time");
  assert.equal(clean.note.depositCall.groth16ProofPlaceholder, true);
  assert.ok(clean.note.aspCiphertextBytes > 64);

  // Verify SDK-exact stateLeaf = Poseidon(COMMITMENT_LEAF_TAG, commitment, timestamp)
  const expectedStateLeaf = engine.hashService.hash([
    COMMITMENT_LEAF_TAG,
    clean.note.commitment,
    toHex(BigInt(clean.note.simulatedTimestamp)),
  ]);
  assert.equal(clean.note.stateLeaf, expectedStateLeaf);

  // Verify SDK-exact deposit pubSignals[1] === tokenId, pubSignals[2] === amountWei & utils.decodeASPCipherText round-trip
  const decoded = decodeFunctionData({ abi: ENTRYPOINT_DEPOSIT_ABI, data: clean.note.depositCall.data });
  const tokenIdField = new EvmAddressFieldConverter().toField(NATIVE_BNB_ASSET);
  assert.equal(decoded.args[0].pubSignals[0], BigInt(clean.note.commitment));
  assert.equal(decoded.args[0].pubSignals[1], BigInt(tokenIdField));
  assert.equal(decoded.args[0].pubSignals[2], 3_500_000_000_000_000_000n);
  assert.equal(decoded.args[0].pubSignals[3], BigInt(clean.note.depositContext));
  const aspDecoded = sdkUtils.decodeASPCipherText(
    decoded.args[2],
    { aspPrivateKey: aspKp.privateKey },
    { cryptoService: engine.cryptoService }
  );
  assert.equal(aspDecoded.noteAddressHash, clean.note.noteAddressHash);
  assert.equal(aspDecoded.metadata, "0x0");

  const flagged = await engine.shieldDeposit(run.runId, { amountBnb: "0.5", isFlaggedSource: true });
  assert.equal(flagged.note.aspStatus, "BLOCKED_BY_ASP");

  // Ragequit alone must NOT silently approve clean notes
  const rqOnly = await engine.runAspScreening(run.runId, { approvePendingClean: false, triggerRagequitOnBlocked: true });
  assert.equal(rqOnly.approvedCount, 0);
  assert.equal(rqOnly.ragequits.length, 1);
  assert.equal(rqOnly.ragequits[0].returnedToDepositor, run.treasuryDepositor);

  // Now approve clean notes in ASP & verify SDK-exact labelHash leaf
  const asp = await engine.runAspScreening(run.runId, { approvePendingClean: true, triggerRagequitOnBlocked: false });
  assert.equal(asp.approvedCount, 1);
  assert.equal(asp.verifiedProofs[0].verified, true);
  assert.equal(asp.verifiedProofs[0].labelHash, engine.noteService.computeLabelHash(clean.note.label));

  // Batch stealth payroll across all 3 recipients
  const payouts = [
    { recipientId: run.recipients[0].id, amountBnb: "1.2" },
    { recipientId: run.recipients[1].id, amountBnb: "0.8" },
    { recipientId: run.recipients[2].id, amountBnb: "0.5" },
  ];
  const { batch } = await engine.executeStealthPayroll(run.runId, { payouts });
  assert.equal(batch.itemCount, 3);
  assert.equal(batch.maxBatchLimit, MAX_BATCH);
  assert.equal(batch.items[0].announceCall.to.toLowerCase(), CANONICAL_ANNOUNCER_ADDRESS.toLowerCase());
  assert.ok(Number(batch.totalRelayFeeBnb) > 0);

  // Recipient 0 scans all 3 announcements -> matches ONLY their own stealth address & recovers exact keypair
  const { report } = engine.scanRecipientAnnouncements(run.runId, { recipientId: run.recipients[0].id });
  assert.equal(report.totalAnnouncementsScanned, 3);
  assert.equal(report.matchedCount, 1);
  assert.equal(report.rejectedOtherRecipients, 2);
  assert.equal(report.matched[0].exactKeypairMatch, true);
  assert.equal(report.matched[0].privateKeyExposed, false);

  // Verify no private keys leak in public state JSON
  const serialized = JSON.stringify(engine.getPublicState(run.runId));
  assert.equal(serialized.includes("spendingPrivateKey"), false);
  assert.equal(serialized.includes("viewingPrivateKey"), false);
  assert.equal(serialized.includes("_priv"), false);
});

test("2. Concurrent deposits serialize cleanly with distinct labels & valid Merkle proofs", async () => {
  const engine = new ShieldPayEngine();
  await engine.init();
  const run = engine.createRun();

  const [d1, d2] = await Promise.all([
    engine.shieldDeposit(run.runId, { amountBnb: "1.0" }),
    engine.shieldDeposit(run.runId, { amountBnb: "1.0" }),
  ]);
  assert.notEqual(d1.note.label, d2.note.label);
  assert.notEqual(d1.note.noteId, d2.note.noteId);
  assert.equal(d1.note.stateProofVerified, true);
  assert.equal(d2.note.stateProofVerified, true);
  assert.equal(engine.getPublicState(run.runId).roots.stateLeavesCount, 2);
});

test("3. Strict input validation: scientific notation, infeasible batch fee, null payout, and >MAX_BATCH", async () => {
  const engine = new ShieldPayEngine();
  await engine.init();
  const run = engine.createRun();

  for (const bad of ["1e-7", "1e-20", 1e-7, " 1.5 ", "0x1", "-1", "0", true, [1], null, "0.0000000000000000001"]) {
    assert.throws(() => parseStrictBnbAmount(bad), /InvalidAmount/);
  }
  assert.equal(parseStrictBnbAmount("0.02"), 20_000_000_000_000_000n);
  assert.equal(parseStrictBnbAmount(0.1), 100_000_000_000_000_000n, "0.1 must parse to exact 0.1 ETH without float drift");

  // Verify vettingFeeBps is applied to depositCall.valueWei
  const withFee = await engine.shieldDeposit(run.runId, {
    amountBnb: "1.0",
    liveNativeConfig: { enabled: true, minAmountWei: "20000000000000000", vettingFeeBps: "50", maxRelayFeeWei: "2000000000000000000" },
    rpcLive: true,
  });
  assert.equal(withFee.note.depositCall.vettingFeeWei, "5000000000000000");
  assert.equal(withFee.note.depositCall.valueWei, "1005000000000000000");
  assert.equal(withFee.note.depositCall.configSource, "live-bsc-rpc");

  await assert.rejects(() => engine.shieldDeposit(run.runId, { amountBnb: "0.005" }), /BelowMinDeposit/);
  await engine.shieldDeposit(run.runId, { amountBnb: "2.0" });
  await engine.runAspScreening(run.runId);

  // Dust payout (<0.02 BNB) rejected cleanly before fee erosion
  await assert.rejects(
    () => engine.executeStealthPayroll(run.runId, { payouts: [{ recipientId: run.recipients[0].id, amountBnb: "0.0006" }] }),
    /BelowMinPayout/
  );

  // Direct SDK computeBatchFees InfeasibleBatchFee check
  assert.throws(
    () => computeBatchFees({ relayCost: 500_000_000_000_000n, feeBps: 30n, flatFee: 0n, maxRelayFee: 2_000_000_000_000_000_000n, amountOuts: [100_000_000_000_000n] }),
    (err) => err.name === "InfeasibleBatchFee"
  );

  // Null payout entry
  await assert.rejects(
    () => engine.executeStealthPayroll(run.runId, { payouts: [null] }),
    /UnknownRecipient/
  );

  // Exceed MAX_BATCH
  const tooMany = Array.from({ length: MAX_BATCH + 1 }, () => ({
    recipientId: run.recipients[0].id,
    amountBnb: "0.1",
  }));
  await assert.rejects(() => engine.executeStealthPayroll(run.runId, { payouts: tooMany }), /BatchExceedsMax/);
});

test("4. HTTP Server: malformed Host/Cookie resilience, session isolation (403), validation (400), payload limit (413), rate limit (429)", async () => {
  const server = createAppServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // Malformed Cookie must NOT throw 500
    const badCookie = await fetch(`${base}/api/health`, { headers: { Cookie: "a=%E0%A4%A" } });
    assert.equal(badCookie.status, 200);

    // Create session A
    const sA = await fetch(`${base}/api/session/state`);
    const cookieA = sA.headers.get("set-cookie").split(";")[0];
    const dataA = await sA.json();
    assert.equal(dataA.ok, true);

    // Unauthenticated deposit -> 403
    const unauth = await fetch(`${base}/api/deposit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ runId: dataA.state.runId, amountBnb: "1.0" }),
    });
    assert.equal(unauth.status, 403);

    // Cross-session mutation -> 403
    const sB = await fetch(`${base}/api/session/state`);
    const cookieB = sB.headers.get("set-cookie").split(";")[0];
    const cross = await fetch(`${base}/api/deposit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieB },
      body: JSON.stringify({ runId: dataA.state.runId, amountBnb: "1.0" }),
    });
    assert.equal(cross.status, 403);

    // Scientific notation string -> 400 (NOT 500)
    const sci = await fetch(`${base}/api/deposit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: JSON.stringify({ runId: dataA.state.runId, amountBnb: "1e-7" }),
    });
    assert.equal(sci.status, 400);

    // Oversized body -> 413
    const huge = await fetch(`${base}/api/deposit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieA },
      body: "x".repeat(70_000),
    });
    assert.equal(huge.status, 413);

    // Exceed 5 new sessions / min / IP (2 already created; 3 more pass, 6th -> 429)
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
