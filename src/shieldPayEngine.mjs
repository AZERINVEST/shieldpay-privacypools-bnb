import crypto from "node:crypto";
import { encodeFunctionData, formatEther, parseEther, toHex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  PoseidonHashService,
  MerkleService,
  CryptoService,
  NoteComputationService,
  EvmAddressFieldConverter,
  EvmContextHashService,
  TokenIdFieldSchema,
  ENTRYPOINT_DEPOSIT_ABI,
  COMMITMENT_LEAF_TAG,
  utils as sdkUtils,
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
import { BNB_PRIVACY_POOLS_V2, NATIVE_BNB_ASSET, isValidX25519PublicKey } from "./bnbConfig.mjs";

const MAX_RUNS = 120;
const MAX_NOTES_PER_RUN = 40;
const MAX_BATCHES_PER_RUN = 20;
const MAX_RAGEQUITS_PER_RUN = MAX_NOTES_PER_RUN;

const RELAY_GAS_COST_WEI = 500_000_000_000_000n; // 0.0005 BNB single-tx relay cost
const RELAY_FEE_BPS = 30n; // 0.30% proportional fee
const DEFAULT_MIN_DEPOSIT_WEI = 20_000_000_000_000_000n; // 0.02 BNB
const MIN_PAYOUT_WEI = 20_000_000_000_000_000n; // 0.02 BNB minimum payout (prevents fee-eaten dust)
const DEFAULT_MAX_RELAY_FEE_WEI = 2_000_000_000_000_000_000n; // 2.0 BNB
const MAX_DEMO_AMOUNT_WEI = 1_000_000_000_000_000_000_000n; // 1000 BNB cap

const DECIMAL_RE = /^\d+(?:\.\d{1,18})?$/;

/**
 * Strict BNB decimal parser: rejects scientific notation (1e-7), booleans, arrays,
 * leading/trailing whitespace, negatives, >18 decimals, or >1000 BNB.
 * Uses String(raw) for numbers (never .toFixed(18)) so 0.1 parses to exact 100000000000000000n wei.
 */
export function parseStrictBnbAmount(raw) {
  let str;
  if (typeof raw === "string") {
    str = raw;
  } else if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) {
    str = String(raw);
  } else {
    throw new Error("InvalidAmount");
  }
  if (!DECIMAL_RE.test(str)) {
    throw new Error("InvalidAmount");
  }
  let wei;
  try {
    wei = parseEther(str);
  } catch {
    throw new Error("InvalidAmount");
  }
  if (wei <= 0n || wei > MAX_DEMO_AMOUNT_WEI) {
    throw new Error("InvalidAmount");
  }
  return wei;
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
    // Private keys stay server-side in ephemeral demo session memory ONLY to run the recipient-side
    // scan/recovery verification; NEVER serialized into any API response.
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
    this.addressConverter = new EvmAddressFieldConverter();
    this.contextHashService = new EvmContextHashService();
    this.merkleService = null;
    this.noteService = null;
    this.ready = false;
    this._initPromise = null;
    this.runs = new Map();
    this._runLocks = new Map();
  }

  async init() {
    if (this.ready) return;
    if (this._initPromise) return this._initPromise;
    this._initPromise = (async () => {
      await this.hashService.initialize();
      this.merkleService = new MerkleService({ hashService: this.hashService });
      this.noteService = new NoteComputationService({
        hashService: this.hashService,
        cryptoService: this.cryptoService,
        tokenIdFieldSchema: TokenIdFieldSchema,
      });
      this.ready = true;
    })().finally(() => {
      this._initPromise = null;
    });
    return this._initPromise;
  }

  /** Serializes all state mutations for a given runId to prevent async race conditions. */
  async _withRunLock(runId, fn) {
    const prev = this._runLocks.get(runId) || Promise.resolve();
    let release;
    const gate = new Promise((r) => {
      release = r;
    });
    const tail = prev.then(() => gate);
    this._runLocks.set(runId, tail);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this._runLocks.get(runId) === tail) {
        this._runLocks.delete(runId);
      }
    }
  }

  _evictIfNeeded() {
    while (this.runs.size >= MAX_RUNS) {
      const oldestKey = this.runs.keys().next().value;
      if (oldestKey === undefined) break;
      this.runs.delete(oldestKey);
      this._runLocks.delete(oldestKey);
    }
  }

  createRun() {
    this._evictIfNeeded();
    const runId = `sp_${crypto.randomBytes(6).toString("hex")}`;
    const treasuryViewingKeyPair = this.cryptoService.generateEphemeralKeyPair();
    const recipients = [
      createRecipientWallet("Core Solidity Dev", "Alice (Audits & Contracts)"),
      createRecipientWallet("AI Agent Infra", "Sentinel-04 (Autonomous Ops)"),
      createRecipientWallet("Security Researcher", "Bob (ZK & Bug Bounty)"),
    ];
    const run = {
      runId,
      createdAt: new Date().toISOString(),
      treasuryDepositor: "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
      treasuryViewingPubKey: treasuryViewingKeyPair.publicKey,
      // Kept strictly in ephemeral demo session memory so NoteData remains decryptable; never serialized.
      _treasuryViewingPrivKey: treasuryViewingKeyPair.privateKey,
      nextNoteSeq: 1,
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
    this._runLocks.delete(runId);
  }

  _getRun(runId) {
    const run = this.runs.get(runId);
    if (!run) throw new Error("RunNotFound");
    return run;
  }

  /**
   * Step 1: Official Privacy Pools v2 NoteComputationService commitments +
   * XChaCha20-Poly1305 AEAD ASP ciphertext (0xbow wire format) +
   * RLP v2 encrypted NoteData + LeanIMT Merkle proof verification.
   */
  async shieldDeposit(runId, { amountBnb, aspPublicKey, liveNativeConfig = null, rpcLive = false, isFlaggedSource = false }) {
    await this.init();
    return this._withRunLock(runId, async () => {
      const run = this._getRun(runId);
      if (run.shieldedNotes.length + run.blockedNotes.length >= MAX_NOTES_PER_RUN) {
        throw new Error("SessionNoteLimitReached");
      }

      if (liveNativeConfig && liveNativeConfig.enabled === false) {
        throw new Error("AssetNotEnabled");
      }

      const amountWei = parseStrictBnbAmount(amountBnb);
      const minDepositWei = liveNativeConfig?.minAmountWei
        ? BigInt(liveNativeConfig.minAmountWei)
        : DEFAULT_MIN_DEPOSIT_WEI;
      if (amountWei < minDepositWei) {
        throw new Error("BelowMinDeposit");
      }
      const vettingFeeBps = liveNativeConfig?.vettingFeeBps ? BigInt(liveNativeConfig.vettingFeeBps) : 0n;
      const vettingFeeWei = (amountWei * vettingFeeBps) / 10_000n;
      const totalDepositValueWei = amountWei + vettingFeeWei;

      const valueHex = toHex(amountWei);
      const ownerAddressField = this.addressConverter.toField(run.treasuryDepositor);
      const tokenIdField = this.addressConverter.toField(NATIVE_BNB_ASSET);

      // Official Privacy Pools v2 CSPRNG noteSecret & depositSecret (non-enumerable labels)
      const noteSecret = this.cryptoService.generateSecret();
      const depositSecret = this.cryptoService.generateSecret();

      // Official Privacy Pools v2 NoteComputationService formulas
      const noteAddressHash = this.noteService.computeNoteAddressHash(ownerAddressField, noteSecret);
      const precommitment = this.noteService.computePrecommitment(noteAddressHash, tokenIdField, valueHex);
      const label = this.noteService.computeLabel(precommitment, depositSecret);
      const commitment = this.noteService.computeFullCommitment({
        noteAddressHash,
        tokenId: tokenIdField,
        value: valueHex,
        label,
      });

      // Official Privacy Pools v2 XChaCha20-Poly1305 AEAD ASP ciphertext via SDK utils.encodeASPCipherText
      const validatedAspKey = isValidX25519PublicKey(aspPublicKey)
        ? aspPublicKey
        : BNB_PRIVACY_POOLS_V2.fallbackAspPublicKey;
      const aspCiphertext = sdkUtils.encodeASPCipherText(
        {
          noteAddressHash,
          tokenId: tokenIdField,
          value: valueHex,
          depositSecret,
          metadata: "0x0",
        },
        { aspPublicKey: validatedAspKey },
        { cryptoService: this.cryptoService }
      );

      // Official Privacy Pools v2 RLP + AEAD NoteData (separate ephemeral keypair from ASP)
      const noteData = this.noteService.generateNoteData(
        { noteSecret, value: valueHex, tokenId: tokenIdField, label },
        run.treasuryViewingPubKey
      );

      // Official v2 state tree leaf: Poseidon(COMMITMENT_LEAF_TAG, commitment, timestamp)
      // In production timestamp comes from the mined deposit block; simulated locally in zero-gas demo.
      const simulatedDepositTimestamp = BigInt(Math.floor(Date.now() / 1000));
      const stateLeaf = this.hashService.hash([
        COMMITMENT_LEAF_TAG,
        commitment,
        toHex(simulatedDepositTimestamp),
      ]);

      // Build & verify LeanIMT state tree without mutating state until verified
      const nextLeaves = [...run.stateLeaves, stateLeaf];
      const stateTree = this.merkleService.generateTree(nextLeaves);
      const leafIndex = nextLeaves.length - 1;
      const rawProof = stateTree.generateProof(leafIndex);
      const stateProof = {
        root: stateTree.root,
        leaf: stateLeaf,
        index: rawProof.index,
        siblings: rawProof.siblings,
      };
      const stateProofVerified = await this.merkleService.verifyMerkleProof(stateProof);
      if (!stateProofVerified) {
        throw new Error("MerkleProofVerificationFailed");
      }

      // Entrypoint v2 deposit() ABI encoding preview (placeholder Groth16 proof — non-broadcastable in zero-gas demo)
      const depositContext = this.contextHashService.computeDepositContext(noteData);
      const depositCalldata = encodeFunctionData({
        abi: ENTRYPOINT_DEPOSIT_ABI,
        functionName: "deposit",
        args: [
          {
            pA: [0n, 0n],
            pB: [
              [0n, 0n],
              [0n, 0n],
            ],
            pC: [0n, 0n],
            pubSignals: [BigInt(commitment), BigInt(tokenIdField), amountWei, BigInt(depositContext)],
          },
          {
            hint: noteData.hint,
            data: noteData.data,
          },
          aspCiphertext,
        ],
      });

      const noteSeq = run.nextNoteSeq++;
      const noteRecord = {
        noteId: `note_${noteSeq}`,
        amountWei: amountWei.toString(),
        amountBnb: formatEther(amountWei),
        remainingWei: amountWei.toString(),
        remainingBnb: formatEther(amountWei),
        noteAddressHash,
        precommitment,
        label,
        labelHash: this.noteService.computeLabelHash(label),
        commitment,
        stateLeaf,
        simulatedTimestamp: simulatedDepositTimestamp.toString(),
        depositContext,
        noteDataHint: noteData.hint,
        aspCiphertextBytes: (aspCiphertext.length - 2) / 2,
        aspEncryptionScheme: "SDK utils.encodeASPCipherText (X25519 + XChaCha20-Poly1305 AEAD)",
        stateLeafIndex: stateProof.index,
        stateRoot: stateTree.root,
        stateProofVerified,
        aspStatus: isFlaggedSource ? "BLOCKED_BY_ASP" : "PENDING_ASP_REVIEW",
        ragequitExecuted: false,
        depositCall: {
          to: BNB_PRIVACY_POOLS_V2.contracts.Entrypoint,
          asset: NATIVE_BNB_ASSET,
          netNoteWei: amountWei.toString(),
          vettingFeeBps: vettingFeeBps.toString(),
          vettingFeeWei: vettingFeeWei.toString(),
          valueWei: totalDepositValueWei.toString(),
          configSource: rpcLive ? "live-bsc-rpc" : "fallback-verified",
          data: depositCalldata,
          groth16ProofPlaceholder: true,
        },
        createdAt: new Date().toISOString(),
      };

      // Commit state atomically after all async verifications succeed
      run.stateLeaves = nextLeaves;
      run.stateRoot = stateTree.root;
      if (isFlaggedSource) {
        run.blockedNotes.push(noteRecord);
      } else {
        run.shieldedNotes.push(noteRecord);
      }

      return {
        note: noteRecord,
        state: this.getPublicState(runId),
      };
    });
  }

  /**
   * Step 2: ASP Association Set LeanIMT inclusion proof (O(N) single tree build) +
   * optional self-custodial Ragequit on blocked notes (decoupled from clean-note approval).
   */
  async runAspScreening(runId, { approvePendingClean = true, triggerRagequitOnBlocked = false } = {}) {
    await this.init();
    return this._withRunLock(runId, async () => {
      const run = this._getRun(runId);

      let newlyApprovedCount = 0;
      if (approvePendingClean) {
        const pendingClean = run.shieldedNotes.filter((n) => n.aspStatus === "PENDING_ASP_REVIEW");
        for (const note of pendingClean) {
          if (!run.aspApprovedLabels.includes(note.label)) {
            run.aspApprovedLabels.push(note.label);
          }
          note.aspStatus = "APPROVED_IN_ASP";
          newlyApprovedCount += 1;
        }
      }

      const proofs = [];
      if (approvePendingClean && run.aspApprovedLabels.length > 0) {
        // Official SDK ASP tree leaves: Poseidon(label) via noteService.computeLabelHash(label)
        const aspLeaves = run.aspApprovedLabels.map((l) => this.noteService.computeLabelHash(l));
        const aspTree = this.merkleService.generateTree(aspLeaves);
        run.aspLocalRoot = aspTree.root;
        for (const note of run.shieldedNotes) {
          if (note.aspStatus === "APPROVED_IN_ASP") {
            const idx = run.aspApprovedLabels.indexOf(note.label);
            const rawProof = aspTree.generateProof(idx);
            const proof = {
              root: aspTree.root,
              leaf: aspLeaves[idx],
              index: rawProof.index,
              siblings: rawProof.siblings,
            };
            const valid = await this.merkleService.verifyMerkleProof(proof);
            note.aspProofVerified = valid;
            note.aspLeafIndex = proof.index;
            proofs.push({
              noteId: note.noteId,
              label: note.label,
              labelHash: aspLeaves[idx],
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
          if (!blocked.ragequitExecuted && run.ragequitEvents.length < MAX_RAGEQUITS_PER_RUN) {
            blocked.ragequitExecuted = true;
            blocked.remainingWei = "0";
            blocked.remainingBnb = "0";
            const rq = {
              noteId: blocked.noteId,
              label: blocked.label,
              returnedToDepositor: run.treasuryDepositor,
              amountBnb: blocked.amountBnb,
              reason:
                "Excluded from ASP Association Set; self-custodial ragequit returns funds to original depositor without relayer permission.",
              timestamp: new Date().toISOString(),
            };
            run.ragequitEvents.push(rq);
            ragequits.push(rq);
          }
        }
      }

      return {
        newlyApprovedCount,
        approvedCount: run.aspApprovedLabels.length,
        aspLocalRoot: run.aspLocalRoot,
        verifiedProofs: proofs,
        blockedCount: run.blockedNotes.length,
        ragequits,
        state: this.getPublicState(runId),
      };
    });
  }

  /**
   * Step 3: Batch private payroll using official:
   * - computeBatchFees() (anti-cherry-pick per-item fee math, MAX_BATCH = 10, live maxRelayFee)
   * - generateEphemeralKeyPair / deriveStealthAddress / buildAnnounceCall (ERC-5564)
   */
  async executeStealthPayroll(runId, { payouts, liveNativeConfig = null }) {
    await this.init();
    return this._withRunLock(runId, async () => {
      const run = this._getRun(runId);

      if (run.payrollBatches.length >= MAX_BATCHES_PER_RUN) {
        throw new Error("SessionBatchLimitReached");
      }
      if (!Array.isArray(payouts) || payouts.length === 0) {
        throw new Error("EmptyPayouts");
      }
      if (payouts.length > MAX_BATCH) {
        throw new Error("BatchExceedsMax");
      }

      const approvedNotes = run.shieldedNotes.filter(
        (n) => n.aspStatus === "APPROVED_IN_ASP" && BigInt(n.remainingWei) > 0n
      );
      const totalAvailableWei = approvedNotes.reduce((acc, n) => acc + BigInt(n.remainingWei), 0n);
      if (totalAvailableWei === 0n) {
        throw new Error("NoApprovedShieldedFunds");
      }

      const parsedItems = payouts.map((p) => {
        if (!p || typeof p !== "object" || typeof p.recipientId !== "string") {
          throw new Error("UnknownRecipient");
        }
        const rec = run.recipients.find((r) => r.id === p.recipientId);
        if (!rec) throw new Error("UnknownRecipient");
        const amountWei = parseStrictBnbAmount(p.amountBnb);
        if (amountWei < MIN_PAYOUT_WEI) throw new Error("BelowMinPayout");
        return { recipient: rec, amountWei };
      });

      const amountOuts = parsedItems.map((i) => i.amountWei);
      const totalOutWei = amountOuts.reduce((a, b) => a + b, 0n);
      if (totalOutWei > totalAvailableWei) {
        throw new Error("InsufficientShieldedBalance");
      }

      const maxRelayFeeWei = liveNativeConfig?.maxRelayFeeWei
        ? BigInt(liveNativeConfig.maxRelayFeeWei)
        : DEFAULT_MAX_RELAY_FEE_WEI;

      // Official anti-cherry-pick batch relay fee math from @0xbow/privacy-pools-v2-sdk/batch-fee
      const itemFees = computeBatchFees({
        relayCost: RELAY_GAS_COST_WEI,
        feeBps: RELAY_FEE_BPS,
        flatFee: 0n,
        maxRelayFee: maxRelayFeeWei,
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
    });
  }

  /**
   * Step 4: Recipient-side ERC-5564 announcement scanning + stealth private key recovery check.
   * Proves ONLY the intended recipient can detect & spend the stealth payout (never leaks private keys!).
   */
  scanRecipientAnnouncements(runId, { recipientId }) {
    if (typeof recipientId !== "string") throw new Error("UnknownRecipient");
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
