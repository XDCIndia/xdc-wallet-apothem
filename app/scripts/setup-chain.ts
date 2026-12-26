// Measures a chain and prepares it for the app: picks the wallet contract that fits, makes and funds
// a faucet key, and deploys the shared verifier contracts, a HybridDeployer and (if out/EntryPoint.json
// exists) an ERC-4337 v0.7 EntryPoint when the full wallet is used.
// Records the genesis hash: when it changes the chain was reset, everything is deployed again and the
// page tells users with saved wallets.
// Safe to repeat. usage: node scripts/setup-chain.ts all | CHAIN_ID [RPC_URL]
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { concatHex, encodeAbiParameters, parseEther, formatEther, size, toHex, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { CHAINS, type ChainInfo, type ChainState } from "../src/chains.ts";
import { Rpc } from "../src/rpc.ts";
import { SCHEMES } from "../src/schemes.ts";
import type { Artifact } from "../src/wallet.ts";

// The public Hardhat test key that the xOne devnets fund at genesis. Not a secret, never use it for real money.
const DEV_KEY: Hex = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const V4_GAS = 38_000_000n, V3_GAS = 22_000_000n, COMPACT_GAS = 1_400_000n; // V3 creation measured 19.4M gas on 5051/5056/5057 (2026-12-22), plus 12%

/**
 * The block from which the chain refuses classical ECDSA transactions (xOne post-quantum Stage 3/4), or null.
 * The faucet and every wallet's fee account send ECDSA transactions, so the wallet cannot run there.
 */
async function ecdsaFrozenSince(rpc: Rpc): Promise<number | null> {
  const r = await rpc.raw("eth_getPqMigrationStage", ["latest"]).catch(() => null);
  const s = r?.result as { stageIndex?: Hex; stage3Block?: Hex } | undefined;
  return s?.stageIndex && Number(s.stageIndex) >= 3 && s.stage3Block ? Number(s.stage3Block) : null;
}

async function feeAllowed(rpc: Rpc, chainId: number, gas: bigint): Promise<boolean> {
  // An unfunded key: the node answers "insufficient funds" when the fee is allowed, so nothing is ever sent.
  const a = privateKeyToAccount(generatePrivateKey());
  const price = (BigInt(await rpc.call<Hex>("eth_gasPrice")) * 108n) / 100n;
  const r = await rpc.raw("eth_sendRawTransaction", [await a.signTransaction({ type: "legacy", chainId, nonce: 0, gasPrice: price, gas, to: a.address })]);
  if (/insufficient funds/i.test(r.error?.message ?? "")) return true;
  if (/cap/i.test(r.error?.message ?? "")) return false;
  throw new Error(`Unexpected answer to the fee test: ${r.error?.message ?? "accepted"}`);
}

/** Falcon signatures whose wallet can be created inside one block. Code storage is far dearer on some chains. */
async function falconFits(rpc: Rpc, from: Address): Promise<string[]> {
  const v4 = JSON.parse(readFileSync("out/HybridAccountV4.json", "utf8")) as { deployedBytecode: Hex };
  const bytes = toHex(size(v4.deployedBytecode), { size: 2 }).slice(2);
  const code = BigInt(await rpc.call<Hex>("eth_estimateGas", [{ from, data: `0x61${bytes}6000f3` }])); // creates as many bytes as V4 has
  const limit = BigInt((await rpc.call<{ gasLimit: Hex }>("eth_getBlockByNumber", ["latest", false])).gasLimit);
  return ([["Falcon-512", 3_500_000n], ["Falcon-1024", 6_600_000n]] as const).filter(([, check]) => code + check < (limit * 4n) / 5n).map(([n]) => n);
}

/** The canonical ERC-4337 v0.7 EntryPoint address (deployed through the deterministic deployment proxy). */
const CANONICAL_ENTRY_POINT: Address = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";
const hasCode = async (rpc: Rpc, a: Address): Promise<boolean> => (await rpc.call<Hex>("eth_getCode", [a, "latest"])) !== "0x";

/**
 * An EntryPoint v0.7: the canonical one if the chain has it, else ours from an earlier run, else a new
 * deployment of out/EntryPoint.json (compile it with `AA_DIR=... npm run compile`). Our copy is NOT at
 * the canonical address: bundlers must be told its address. Null when there is no artifact.
 */
async function entryPoint(rpc: Rpc, chainId: number, sk: Hex, had?: Address): Promise<Address | undefined> {
  if (await hasCode(rpc, CANONICAL_ENTRY_POINT)) return CANONICAL_ENTRY_POINT;
  if (had && (await hasCode(rpc, had))) return had;
  if (!existsSync("out/EntryPoint.json")) return undefined;
  const art = JSON.parse(readFileSync("out/EntryPoint.json", "utf8")) as Artifact;
  const r = await rpc.receipt(await rpc.send(sk, chainId, { data: art.bytecode }));
  if (r.status !== "0x1" || !r.contractAddress) throw new Error("EntryPoint failed to deploy");
  return r.contractAddress;
}

async function setup(c: ChainInfo): Promise<ChainState> {
  const rpc = new Rpc(c.rpc);
  const state: ChainState = { chainId: c.id, rpc: c.rpc, kind: null, reason: "", verifiers: {} };
  try {
    if (Number(await rpc.call<Hex>("eth_chainId")) !== c.id) throw new Error("wrong chain id");
  } catch { return { ...state, reason: "This chain has no public RPC yet." }; }
  const before = existsSync(`state/chain-${c.id}.json`) ? (JSON.parse(readFileSync(`state/chain-${c.id}.json`, "utf8")) as ChainState) : undefined;
  state.genesis = (await rpc.call<{ hash: Hex }>("eth_getBlockByNumber", ["0x0", false])).hash;
  state.resets = before?.resets ?? [];
  if (before?.deprecated) state.deprecated = before.deprecated;
  const reset = !!before?.genesis && before.genesis !== state.genesis;
  if (reset) {
    // Nothing deployed before the reset exists any more. Saved wallets are told by the page.
    state.resets = [{ from: before.genesis!, to: state.genesis, seen: new Date().toISOString() }, ...state.resets].slice(0, 10);
    console.log(`  ${c.id} was reset: genesis ${before.genesis} -> ${state.genesis}. Deploying again.`);
  }

  for (const s of Object.values(SCHEMES)) {
    if (s.precompile && (await rpc.call<Hex>("eth_call", [{ to: s.precompile, data: "0x00" }, "latest"])).length === 66) state.verifiers[s.name] = s.precompile;
  }
  const native = !!state.verifiers["ML-DSA-65"];
  const frozen = await ecdsaFrozenSince(rpc);
  if (frozen !== null) return { ...state, reason: `Since block ${frozen} this chain refuses classical (ECDSA) transactions (post-quantum Stage 3/4). Creating a wallet and paying its fee still need one, so the wallet cannot run here yet.` };
  if (await feeAllowed(rpc, c.id, V4_GAS)) state.kind = "v4";
  else if (await feeAllowed(rpc, c.id, V3_GAS)) state.kind = "v3";
  else if (!native) return { ...state, reason: "This chain has no built-in check for post-quantum signatures, and its fee limit is too low to check them in a contract." };
  else if (await feeAllowed(rpc, c.id, COMPACT_GAS)) state.kind = "compact";
  else return { ...state, reason: "This chain's fee limit is too low to create a wallet." };

  const keyFile = `state/faucet-${c.id}.json`;
  if (!existsSync(keyFile)) writeFileSync(keyFile, JSON.stringify({ sk: generatePrivateKey() }), { mode: 0o600 });
  const { sk } = JSON.parse(readFileSync(keyFile, "utf8")) as { sk: Hex };
  const faucet = privateKeyToAccount(sk).address;
  if ((await rpc.balance(faucet)) < parseEther("500")) {
    let h: Hex;
    if (c.local) {
      const [from] = await rpc.call<Address[]>("eth_accounts");
      h = await rpc.call<Hex>("eth_sendTransaction", [{ from, to: faucet, value: toHex(parseEther("100000")), gas: toHex(21000) }]);
    } else h = await rpc.send(DEV_KEY, c.id, { to: faucet, value: parseEther("2000") });
    if ((await rpc.receipt(h)).status !== "0x1") throw new Error("Funding the faucet failed");
  }

  if (state.kind !== "compact") {
    const old = reset ? undefined : before;
    const load = (n: string): Artifact => JSON.parse(readFileSync(`out/${n}.json`, "utf8")) as Artifact;
    for (const name of native ? Object.keys(state.verifiers) : await falconFits(rpc, faucet)) {
      const s = SCHEMES[name as keyof typeof SCHEMES], had = old?.verifiers[name];
      if (had && had !== s.precompile && (await rpc.call<Hex>("eth_getCode", [had, "latest"])) !== "0x") { state.verifiers[name] = had; continue; }
      const args = !s.precompile ? encodeAbiParameters([{ type: "uint256" }], [s.name === "Falcon-512" ? 9n : 10n]) : encodeAbiParameters(
        [{ type: "string" }, { type: "address" }, { type: "uint256" }, { type: "uint256" }, { type: "uint8" }, { type: "uint16" }],
        [s.name, s.precompile, BigInt(s.pkBytes), BigInt(s.sigBytes), s.schemeId ? 2 : 0, s.schemeId ?? 0],
      );
      const r = await rpc.receipt(await rpc.send(sk, c.id, { data: concatHex([load(s.precompile ? "PrecompileVerifier" : "FalconVerifier").bytecode, args]) }));
      if (r.status !== "0x1" || !r.contractAddress) throw new Error(`${s.name} verifier failed to deploy`);
      state.verifiers[name] = r.contractAddress;
    }
    if (old?.deployer && (await hasCode(rpc, old.deployer))) state.deployer = old.deployer;
    else {
      const r = await rpc.receipt(await rpc.send(sk, c.id, { data: load("HybridDeployer").bytecode }));
      if (r.status !== "0x1" || !r.contractAddress) throw new Error("HybridDeployer failed to deploy");
      state.deployer = r.contractAddress;
    }
    const ep = await entryPoint(rpc, c.id, sk, old?.entryPoint);
    if (ep) state.entryPoint = ep;
  }
  console.log(`  faucet ${faucet} holds ${formatEther(await rpc.balance(faucet))} XDC`);
  return state;
}

const want = process.argv[2];
if (!want) throw new Error("usage: node scripts/setup-chain.ts all | CHAIN_ID [RPC_URL]");
const url = process.argv[3];
const list = want === "all" ? CHAINS : url ? [{ id: Number(want), rpc: url }] : CHAINS.filter((c) => c.id === Number(want));
if (!list.length) throw new Error(`Chain ${want} is not in src/chains.ts. Give its RPC URL as well.`);
mkdirSync("state", { recursive: true, mode: 0o700 });
for (const c of list) {
  try {
    const s = await setup(c);
    writeFileSync(`state/chain-${c.id}.json`, JSON.stringify(s, null, 2));
    console.log(`${c.id}: ${s.kind ?? "view only"} ${s.reason} ${Object.keys(s.verifiers).join(", ")}`);
  } catch (e) { console.log(`${c.id}: setup failed, ${e instanceof Error ? e.message : String(e)}`); process.exitCode = 1; }
}
