import { createPublicClient, http, formatEther } from "viem";
import { bsc } from "viem/chains";
import {
  ViemRPCInteractor,
  ASPRegistryInteractor,
  createEvmEntrypointInteractor,
} from "@0xbow/privacy-pools-v2-sdk";
import { CANONICAL_ANNOUNCER_ADDRESS } from "@0xbow/privacy-pools-v2-sdk/stealth";

export const BNB_MAINNET_RPC = process.env.BSC_RPC_URL || "https://bsc-dataseed.binance.org";
export const OXBOW_ASP_API = "https://api-v2.0xbow.io";
export const NATIVE_BNB_ASSET = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";

const HEX_32_RE = /^0x[0-9a-fA-F]{64}$/;
const ZERO_32 = "0x" + "0".repeat(64);

export function isValidX25519PublicKey(key) {
  return typeof key === "string" && HEX_32_RE.test(key) && key !== ZERO_32;
}

/** Verified live BSC Mainnet (chainId 56) 0xbow Privacy Pools v2 contracts */
export const BNB_PRIVACY_POOLS_V2 = Object.freeze({
  chainId: 56,
  chainName: "BNB Smart Chain Mainnet",
  explorerBase: "https://bscscan.com/address/",
  contracts: Object.freeze({
    Entrypoint: "0xca1e072236D231130059eeA6Bfceb7F4e9a1F0C3",
    PoolVault: "0x0Eb42804BF897662aF851370eaeAdcDBEC1b97ed",
    ASPRegistry: "0x259C0BEa1d783c202509BD3b2688d23b8AEf58B0",
    AccessRouter: "0x40a6bC296D87f71Ab31Ca3Bfb50513441fBD5160",
    PrivacyPoolRelay: "0x01a8Fa4dbb60187aD8d3c3d08E7Fb8C14198A461",
    RelaySwaps: "0xd0395c08DD8eA7671a7A65bDca8E473e8E8260a8",
    ERC5564Announcer: CANONICAL_ANNOUNCER_ADDRESS,
  }),
  fallbackAspPublicKey: "0x3f651e2321b9b78c3690064b025b610942cbf755e28d44726378cf853cfd8f34",
});

const CACHE_OK_MS = 20_000;
const CACHE_ERR_MS = 10_000;

let cachedSnapshot = null;
let cacheExpiresAt = 0;
let inFlightPromise = null;

async function fetchLiveSnapshot() {
  const startedAt = Date.now();
  const publicClient = createPublicClient({
    chain: bsc,
    transport: http(BNB_MAINNET_RPC, { retryCount: 0, timeout: 5000 }),
  });
  const rpcInteractor = new ViemRPCInteractor({ publicClient });
  const aspRegistry = new ASPRegistryInteractor({
    rpcInteractor,
    contractAddress: BNB_PRIVACY_POOLS_V2.contracts.ASPRegistry,
  });
  const entrypoint = createEvmEntrypointInteractor({
    rpcInteractor,
    contractAddress: BNB_PRIVACY_POOLS_V2.contracts.Entrypoint,
  });

  const [blockNumber, aspData, poolVault, nativeCfg, aspKeyResp] = await Promise.all([
    publicClient.getBlockNumber(),
    aspRegistry.getLatestAssociationSetData(),
    entrypoint.getPoolVaultAddress(),
    entrypoint.getAssetConfig(NATIVE_BNB_ASSET),
    fetch(`${OXBOW_ASP_API}/public-key`, { signal: AbortSignal.timeout(4000) })
      .then((r) => (r.ok ? r.json() : null))
      .catch(() => null),
  ]);

  const minAmountWei = BigInt(nativeCfg.minAmount);
  const maxRelayFeeWei = BigInt(nativeCfg.maxRelayFee);
  const vettingFeeBps = BigInt(nativeCfg.vettingFeeBPS);
  const liveKey = aspKeyResp?.publicKey;
  const validLiveKey = isValidX25519PublicKey(liveKey);
  const poolVaultMatchesStatic =
    typeof poolVault === "string" &&
    poolVault.toLowerCase() === BNB_PRIVACY_POOLS_V2.contracts.PoolVault.toLowerCase();

  return {
    live: true,
    fetchedAt: new Date().toISOString(),
    latencyMs: Date.now() - startedAt,
    chainId: 56,
    chainName: BNB_PRIVACY_POOLS_V2.chainName,
    blockNumber: blockNumber.toString(),
    contracts: BNB_PRIVACY_POOLS_V2.contracts,
    liveQueriedContracts: ["Entrypoint", "ASPRegistry", "PoolVault"],
    staticReferenceContracts: ["AccessRouter", "PrivacyPoolRelay", "RelaySwaps", "ERC5564Announcer"],
    verifiedPoolVault: poolVault,
    poolVaultMatchesStatic,
    aspRegistry: {
      latestRoot: String(aspData.root),
      ipfsCID: String(aspData.ipfsCID),
      aspPublicKey: validLiveKey ? liveKey : BNB_PRIVACY_POOLS_V2.fallbackAspPublicKey,
      aspPublicKeySource: validLiveKey ? `${OXBOW_ASP_API}/public-key (live)` : "fallback-verified",
    },
    nativeBnbConfig: {
      asset: NATIVE_BNB_ASSET,
      enabled: Boolean(nativeCfg.enabled),
      minAmountWei: minAmountWei.toString(),
      minAmountBnb: formatEther(minAmountWei),
      maxRelayFeeWei: maxRelayFeeWei.toString(),
      maxRelayFeeBnb: formatEther(maxRelayFeeWei),
      vettingFeeBps: vettingFeeBps.toString(),
    },
  };
}

/**
 * Coalesced, cached read of live BSC Mainnet 0xbow Privacy Pools v2 state.
 * Never leaks RPC URLs or API keys in responses, and never stalls concurrent callers on RPC outage.
 */
export async function getLiveBnbProofSnapshot() {
  const now = Date.now();
  if (cachedSnapshot && now < cacheExpiresAt) {
    return cachedSnapshot;
  }
  if (inFlightPromise) {
    return inFlightPromise;
  }
  inFlightPromise = fetchLiveSnapshot()
    .then((snap) => {
      cachedSnapshot = snap;
      cacheExpiresAt = Date.now() + CACHE_OK_MS;
      return snap;
    })
    .catch((err) => {
      // Strictly redact error message so RPC URLs / query API keys are never exposed
      const safeError = err?.name && err.name !== "Error" ? `${err.name}: BSC RPC unavailable` : "BSC RPC unavailable";
      const degraded = {
        live: false,
        fetchedAt: new Date().toISOString(),
        chainId: 56,
        chainName: BNB_PRIVACY_POOLS_V2.chainName,
        error: safeError,
        contracts: BNB_PRIVACY_POOLS_V2.contracts,
        liveQueriedContracts: ["Entrypoint", "ASPRegistry", "PoolVault"],
        staticReferenceContracts: ["AccessRouter", "PrivacyPoolRelay", "RelaySwaps", "ERC5564Announcer"],
        aspRegistry: {
          latestRoot: null,
          ipfsCID: null,
          aspPublicKey: BNB_PRIVACY_POOLS_V2.fallbackAspPublicKey,
          aspPublicKeySource: "fallback-verified",
        },
        nativeBnbConfig: {
          asset: NATIVE_BNB_ASSET,
          enabled: true,
          minAmountWei: "20000000000000000",
          minAmountBnb: "0.02",
          maxRelayFeeWei: "2000000000000000000",
          maxRelayFeeBnb: "2",
          vettingFeeBps: "0",
        },
      };
      cachedSnapshot = degraded;
      cacheExpiresAt = Date.now() + CACHE_ERR_MS;
      return degraded;
    })
    .finally(() => {
      inFlightPromise = null;
    });

  return inFlightPromise;
}
