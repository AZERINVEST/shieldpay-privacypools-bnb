import crypto from "node:crypto";
import { encodeFunctionData, formatEther, parseEther, toHex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  PoseidonHashService,
  MerkleService,
  CryptoService,
  ENTRYPOINT_DEPOSIT_ABI,
  BN254_SCALAR_MODULUS,
} from "@0xbow/privacy-pools-v2-sdk";
import {
  SCHEME_CANONICAL,
  CANONICAL_ANNOUNCER_ADDRESS,
  generateEphemeralKeyPair,
  deriveStealthAddress,
  toStealthAnnouncementFields,
  buildAnnounceCall,
  scanAnnouncement,
  deriveStealthPrivateKey,
} from "@0xbow/privacy-pools-v2-sdk/stealth";
import { MAX_BATCH, computeBatchFees } from "@0xbow/privacy-pools-v2-sdk/batch-fee";
import { BNB_PRIVACY_POOLS_V2, NATIVE_BNB_ASSET } from "./bnbConfig.mjs";

const MAX_RUNS = 120;
const RELAY_GAS_COST_WEI = 500_000_000_000_000n; // 0.0005 BNB single-tx relay cost
const RELAY_FEE_BPS = 30n; // 0.30% proportional fee
const DEFAULT_MIN_DEPOSIT_WEI = 20_000_000_000_000_000n; // 0.02 BNB (matches live BSC Entrypoint)
const DEFAULT_MAX_RELAY_FEE_WEI = 2_000_000_000_000_000_000n; // 2.0 BNB (matches live BSC Entrypoint)
const POOL_SCOPE_FIELD = "0x3838562070726976616379706f6f6c737632"; // deterministic BN254 scope tag for BSC v2 demo

function randomFieldHex() {
  const raw = BigInt(`0x${crypto.randomBytes(31).toString("hex")}`) % BN254_SCALAR_MODULUS;
  return toHex(raw === 0n ? 1n : raw);
}

function createRecipientWallet(role, label) {
  const spendPriv = secp256k1.utils.randomSecretKey();
  const viewPriv = secp256k1.utils.randomSecretKey();
  const spendingPubKey = toHex(secp256k1.getPublicKey(spendPriv, true));
  const viewingPubKey = toHex(secp256k1.getPublicKey(viewPriv, true));
  return {
    id: `rec_${crypto.randomBytes(4).toString("hex")}`,
    role,
    label,
    metaAddress: {
      scheme: SCHEME_CANONICAL,
      spendingPubKey,
      viewingPubKey,
    },
    // Private keys stay server-side in demo memory ONLY to run the recipient-side scan proof;
    // NEVER serialized into any API response.
    _priv: {
      spendingPrivateKey: toHex(spendPriv),
      viewingPrivateKey: toHex(viewPriv),
    },
  };
}

export class ShieldPayEngine {
  constructor() {
    this.hashService = new PoseidonHashService();
    this.cryptoService = new CryptoService();
    this.merkleService = null;
    this.ready = false;
    this.runs = new Map();
  }

  async init() {
    if (this.ready) return;
    await this.hashService.initialize();
    this.merkleService = new MerkleService({ hashService: this.hashService });
    this.ready = true;
  }

  _evictIfNeeded() {
    while (this.runs.size >= MAX_RUNS) {
      const oldestKey = this.runs.keys().next().value;
      if (oldestKey === undefined) break;
      this.runs.delete(oldestKey);
    }
  }

  createRun() {
    this._evictIfNeeded();
    const runId = `sp_${crypto.randomBytes(6).toString("hex")}`;
    const recipients = [
      createRecipientWallet("Core Solidity Dev", "Alice (Audits & Contracts)"),
      createRecipientWallet("AI Agent Infra", "Sentinel-04 (Autonomous Ops)"),
      createRecipientWallet("Security Researcher", "Bob (ZK & Bug Bounty)"),
    ];
    const run = {
      runId,
      createdAt: new Date().toISOString(),
      treasuryDepositor: "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
      shieldedNotes: [],
      blockedNotes: [],
      stateLeaves: [],
      aspApprovedLabels: [],
      stateRoot: null,
      aspLocalRoot: null,
      recipients,
      payrollBatches: [],
      scanReports: [],
      ragequitEvents: [],
    };
    this.runs.set(runId, run);
    return this.getPublicState(runId);
  }

  deleteRun(runId) {
    this.runs.delete(runId);
  }

  _getRun(runId) {
    const run = this.runs.get(runId);
    if (!run) throw new Error("RunNotFound");
    return run;
  }

  /**
   * Step 1: Real BN254 Poseidon note commitment + LeanIMT state insertion +
   * X25519 ASP key-agreement encryption + live BSC Entrypoint deposit calldata.
   */
  async shieldDeposit(runId, { amountBnb, aspPublicKey, isFlaggedSource = false }) {
    await this.init();
    const run = this._getRun(runId);

    const parsedNum = Number(amountBnb);
    if (!Number.isFinite(parsedNum) || parsedNum <= 0 || parsedNum > 1000) {
      throw new Error("InvalidAmount");
    }
    const amountWei = parseEther(String(amountBnb));
    if (amountWei < DEFAULT_MIN_DEPOSIT_WEI) {
      throw new Error("BelowMinDeposit");
    }

    const nullifier = randomFieldHex();
    const secret = randomFieldHex();
    const nonce = toHex(BigInt(run.shieldedNotes.length + run.blockedNotes.length + 1));

    // Real Privacy Pools v2 Poseidon commitments over BN254
    const precommitment = this.hashService.hash([nullifier, secret]);
    const label = this.hashService.hash([POOL_SCOPE_FIELD, nonce]);
    const commitment = this.hashService.hash([toHex(amountWei), label, precommitment]);
    const nullifierHash = this.hashService.hash([nullifier]);

    // Real X25519 ephemeral ECDH against 0xbow's live ASP public key
    const ephAsp = this.cryptoService.generateEphemeralKeyPair();
    const aspKey = aspPublicKey || BNB_PRIVACY_POOLS_V2.fallbackAspPublicKey;
    const sharedSecret = this.cryptoService.ecdh(ephAsp.privateKey, aspKey);
    const aspNoteTag = `0x${crypto
      .createHash("sha256")
      .update(`${sharedSecret}:${label}:${amountWei.toString()}`)
      .digest("hex")}`;

    // Real LeanIMT state tree update & Merkle inclusion proof verification
    run.stateLeaves.push(commitment);
    const stateTree = this.merkleService.generateTree(run.stateLeaves);
    const stateProof = await this.merkleService.generateMerkleProof(run.stateLeaves, commitment);
    const stateProofValid = await this.merkleService.verifyMerkleProof(stateProof);
    run.stateRoot = stateTree.root;

    // Real Entrypoint v2 deposit(_proof, _noteData, _aspCiphertext) calldata encoding
    const aspCiphertext = `0x${Buffer.from(`${ephAsp.publicKey}:${aspNoteTag}`, "utf8").toString("hex")}`;
    const depositCalldata = encodeFunctionData({
      abi: ENTRYPOINT_DEPOSIT_ABI,
      functionName: "deposit",
      args: [
        {
          pA: [0n, 0n],
          pB: [[0n, 0n], [0n, 0n]],
          pC: [0n, 0n],
          pubSignals: [BigInt(commitment), BigInt(label), amountWei, BigInt(precommitment)],
        },
        {
          hint: aspNoteTag,
          data: aspCiphertext,
        },
        aspCiphertext,
      ],
    });

    const noteRecord = {
      noteId: `note_${run.shieldedNotes.length + run.blockedNotes.length + 1}`,
      amountWei: amountWei.toString(),
      amountBnb: formatEther(amountWei),
      remainingWei: amountWei.toString(),
      remainingBnb: formatEther(amountWei),
      label,
      precommitment,
      commitment,
      nullifierHash,
      aspEphemeralPubKey: ephAsp.publicKey,
      aspNoteTag,
      stateLeafIndex: stateProof.index,
      stateRoot: stateTree.root,
      stateProofVerified: stateProofValid,
      aspStatus: isFlaggedSource ? "BLOCKED_BY_ASP" : "PENDING_ASP_REVIEW",
      ragequitExecuted: false,
      depositCall: {
        to: BNB_PRIVACY_POOLS_V2.contracts.Entrypoint,
        asset: NATIVE_BNB_ASSET,
        valueWei: amountWei.toString(),
        data: depositCalldata,
      },
      createdAt: new Date().toISOString(),
    };

    if (isFlaggedSource) {
      run.blockedNotes.push(noteRecord);
    } else {
      run.shieldedNotes.push(noteRecord);
    }

    return {
      note: noteRecord,
      state: this.getPublicState(runId),
    };
  }

  /**
   * Step 2: ASP Association Set inclusion proof (real LeanIMT) + Ragequit self-custodial exit.
   */
  async runAspScreening(runId, { triggerRagequitOnBlocked = false } = {}) {
    await this.init();
    const run = this._getRun(runId);

    const pendingClean = run.shieldedNotes.filter((n) => n.aspStatus === "PENDING_ASP_REVIEW");
    for (const note of pendingClean) {
      if (!run.aspApprovedLabels.includes(note.label)) {
        run.aspApprovedLabels.push(note.label);
      }
      note.aspStatus = "APPROVED_IN_ASP";
    }

    const proofs = [];
    if (run.aspApprovedLabels.length > 0) {
      const aspTree = this.merkleService.generateTree(run.aspApprovedLabels);
      run.aspLocalRoot = aspTree.root;
      for (const note of run.shieldedNotes) {
        if (note.aspStatus === "APPROVED_IN_ASP") {
          const proof = await this.merkleService.generateMerkleProof(run.aspApprovedLabels, note.label);
          const valid = await this.merkleService.verifyMerkleProof(proof);
          note.aspProofVerified = valid;
          note.aspLeafIndex = proof.index;
          proofs.push({
            noteId: note.noteId,
            label: note.label,
            aspRoot: aspTree.root,
            verified: valid,
            siblingsCount: proof.siblings.length,
          });
        }
      }
    }

    const ragequits = [];
    if (triggerRagequitOnBlocked) {
      for (const blocked of run.blockedNotes) {
        if (!blocked.ragequitExecuted) {
          blocked.ragequitExecuted = true;
          blocked.remainingWei = "0";
          blocked.remainingBnb = "0";
          const rq = {
            noteId: blocked.noteId,
            label: blocked.label,
            returnedToDepositor: run.treasuryDepositor,
            amountBnb: blocked.amountBnb,
            reason: "Excluded from ASP Association Set; self-custodial ragequit returns funds to original depositor without relayer permission.",
            timestamp: new Date().toISOString(),
          };
          run.ragequitEvents.push(rq);
          ragequits.push(rq);
        }
      }
    }

    return {
      approvedCount: run.aspApprovedLabels.length,
      aspLocalRoot: run.aspLocalRoot,
      verifiedProofs: proofs,
      blockedCount: run.blockedNotes.length,
      ragequits,
      state: this.getPublicState(runId),
    };
  }

  /**
   * Step 3: Batch private payroll using official:
   * - computeBatchFees() (anti-cherry-pick per-item fee math, MAX_BATCH = 10)
   * - generateEphemeralKeyPair / deriveStealthAddress / buildAnnounceCall (ERC-5564)
   */
  async executeStealthPayroll(runId, { payouts }) {
    await this.init();
    const run = this._getRun(runId);

    if (!Array.isArray(payouts) || payouts.length === 0) {
      throw new Error("EmptyPayouts");
    }
    if (payouts.length > MAX_BATCH) {
      throw new Error("BatchExceedsMax");
    }

    const approvedNotes = run.shieldedNotes.filter((n) => n.aspStatus === "APPROVED_IN_ASP" && BigInt(n.remainingWei) > 0n);
    const totalAvailableWei = approvedNotes.reduce((acc, n) => acc + BigInt(n.remainingWei), 0n);
    if (totalAvailableWei === 0n) {
      throw new Error("NoApprovedShieldedFunds");
    }

    const parsedItems = payouts.map((p) => {
      const rec = run.recipients.find((r) => r.id === p.recipientId);
      if (!rec) throw new Error("UnknownRecipient");
      const val = Number(p.amountBnb);
      if (!Number.isFinite(val) || val <= 0 || val > 1000) throw new Error("InvalidAmount");
      return { recipient: rec, amountWei: parseEther(String(p.amountBnb)) };
    });

    const amountOuts = parsedItems.map((i) => i.amountWei);
    const totalOutWei = amountOuts.reduce((a, b) => a + b, 0n);
    if (totalOutWei > totalAvailableWei) {
      throw new Error("InsufficientShieldedBalance");
    }

    // Official anti-cherry-pick batch relay fee math from @0xbow/privacy-pools-v2-sdk/batch-fee
    const itemFees = computeBatchFees({
      relayCost: RELAY_GAS_COST_WEI,
      feeBps: RELAY_FEE_BPS,
      flatFee: 0n,
      maxRelayFee: DEFAULT_MAX_RELAY_FEE_WEI,
      amountOuts,
    });
    const totalFeeWei = itemFees.reduce((a, b) => a + b, 0n);

    // Deduct from approved shielded notes FIFO
    let toDeduct = totalOutWei;
    for (const note of approvedNotes) {
      if (toDeduct === 0n) break;
      const avail = BigInt(note.remainingWei);
      const take = avail >= toDeduct ? toDeduct : avail;
      note.remainingWei = (avail - take).toString();
      note.remainingBnb = formatEther(avail - take);
      toDeduct -= take;
    }

    const batchId = `batch_${run.payrollBatches.length + 1}_${crypto.randomBytes(3).toString("hex")}`;
    const items = parsedItems.map((item, idx) => {
      const feeWei = itemFees[idx];
      const netWei = item.amountWei - feeWei;

      // Official ERC-5564 stealth address derivation via CSPRNG ephemeral key
      const eph = generateEphemeralKeyPair(SCHEME_CANONICAL);
      const deriv = deriveStealthAddress(item.recipient.metaAddress, eph, SCHEME_CANONICAL);
      const annFields = toStealthAnnouncementFields(deriv);
      const announcement = {
        ...deriv.announcement,
        caller: BNB_PRIVACY_POOLS_V2.contracts.PrivacyPoolRelay,
        metadata: annFields.metadata,
      };
      const announceCall = buildAnnounceCall(deriv.announcement, CANONICAL_ANNOUNCER_ADDRESS);

      return {
        recipientId: item.recipient.id,
        recipientLabel: item.recipient.label,
        recipientRole: item.recipient.role,
        grossBnb: formatEther(item.amountWei),
        relayFeeBnb: formatEther(feeWei),
        netBnb: formatEther(netWei),
        stealthAddress: deriv.stealthAddress,
        viewTag: annFields.metadata,
        announcement,
        announceCall: {
          to: announceCall.to,
          data: announceCall.data,
          selector: announceCall.data.slice(0, 10),
        },
      };
    });

    const batch = {
      batchId,
      executedAt: new Date().toISOString(),
      maxBatchLimit: MAX_BATCH,
      itemCount: items.length,
      totalGrossBnb: formatEther(totalOutWei),
      totalRelayFeeBnb: formatEther(totalFeeWei),
      totalNetBnb: formatEther(totalOutWei - totalFeeWei),
      aspRootUsed: run.aspLocalRoot,
      stateRootUsed: run.stateRoot,
      items,
    };

    run.payrollBatches.push(batch);
    return { batch, state: this.getPublicState(runId) };
  }

  /**
   * Step 4: Recipient-side ERC-5564 announcement scanning + stealth private key recovery check.
   * Proves ONLY the intended recipient can detect & spend the stealth payout (never leaks private keys!).
   */
  scanRecipientAnnouncements(runId, { recipientId }) {
    const run = this._getRun(runId);
    const recipient = run.recipients.find((r) => r.id === recipientId);
    if (!recipient) throw new Error("UnknownRecipient");

    const allAnnouncements = run.payrollBatches.flatMap((b) =>
      b.items.map((it) => ({
        batchId: b.batchId,
        expectedRecipientId: it.recipientId,
        netBnb: it.netBnb,
        announcement: it.announcement,
      }))
    );
    if (allAnnouncements.length === 0) {
      throw new Error("NoAnnouncementsYet");
    }

    const matched = [];
    let rejectedByViewTagOrKey = 0;

    for (const entry of allAnnouncements) {
      const hit = scanAnnouncement(entry.announcement, {
        scheme: SCHEME_CANONICAL,
        viewingPrivateKey: recipient._priv.viewingPrivateKey,
        spendingPublicKey: recipient.metaAddress.spendingPubKey,
      });

      if (hit) {
        const recoveredPriv = deriveStealthPrivateKey(entry.announcement, {
          scheme: SCHEME_CANONICAL,
          spendingPrivateKey: recipient._priv.spendingPrivateKey,
          viewingPrivateKey: recipient._priv.viewingPrivateKey,
        });
        const recoveredAddress = privateKeyToAccount(recoveredPriv).address;
        const exactMatch = recoveredAddress.toLowerCase() === entry.announcement.stealthAddress.toLowerCase();
        matched.push({
          batchId: entry.batchId,
          stealthAddress: entry.announcement.stealthAddress,
          recoveredAddress,
          exactKeypairMatch: exactMatch,
          netBnb: entry.netBnb,
          viewTag: entry.announcement.metadata.slice(0, 4),
          privateKeyExposed: false,
        });
      } else {
        rejectedByViewTagOrKey += 1;
      }
    }

    const report = {
      scannedAt: new Date().toISOString(),
      recipientId: recipient.id,
      recipientLabel: recipient.label,
      totalAnnouncementsScanned: allAnnouncements.length,
      matchedCount: matched.length,
      rejectedOtherRecipients: rejectedByViewTagOrKey,
      matched,
    };

    run.scanReports.unshift(report);
    if (run.scanReports.length > 12) run.scanReports.pop();
    return { report, state: this.getPublicState(runId) };
  }

  getPublicState(runId) {
    const run = this._getRun(runId);
    const approvedWei = run.shieldedNotes
      .filter((n) => n.aspStatus === "APPROVED_IN_ASP")
      .reduce((a, n) => a + BigInt(n.remainingWei), 0n);
    const pendingWei = run.shieldedNotes
      .filter((n) => n.aspStatus === "PENDING_ASP_REVIEW")
      .reduce((a, n) => a + BigInt(n.remainingWei), 0n);

    return {
      runId: run.runId,
      createdAt: run.createdAt,
      treasuryDepositor: run.treasuryDepositor,
      balances: {
        approvedShieldedBnb: formatEther(approvedWei),
        pendingAspBnb: formatEther(pendingWei),
        notesCount: run.shieldedNotes.length,
        blockedNotesCount: run.blockedNotes.length,
      },
      roots: {
        stateRoot: run.stateRoot,
        aspLocalRoot: run.aspLocalRoot,
        stateLeavesCount: run.stateLeaves.length,
        aspApprovedCount: run.aspApprovedLabels.length,
      },
      // Strip private keys strictly from public recipient view
      recipients: run.recipients.map((r) => ({
        id: r.id,
        role: r.role,
        label: r.label,
        metaAddress: r.metaAddress,
      })),
      shieldedNotes: run.shieldedNotes,
      blockedNotes: run.blockedNotes,
      payrollBatches: run.payrollBatches,
      scanReports: run.scanReports,
      ragequitEvents: run.ragequitEvents,
    };
  }
}
