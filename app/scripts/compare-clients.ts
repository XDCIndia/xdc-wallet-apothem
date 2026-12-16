// On a chain run by several clients, checks that every client computes the same result for our
// contracts BEFORE a transaction is sent. A disagreement here could split the chain.
// usage: node scripts/compare-clients.ts deploy|pay CHAIN_ID URL...
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { bytesToHex, concatHex, encodeAbiParameters, encodeFunctionData, hexToBytes, keccak256, toHex, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { Rpc } from "../src/rpc.ts";
import { SCHEMES, type SchemeName } from "../src/schemes.ts";
import { Wallet, ecdsa, type Artifact } from "../src/wallet.ts";
import type { ChainState } from "../src/chains.ts";

const [, , mode, id, ...urls] = process.argv;
const load = (n: string): Artifact => JSON.parse(readFileSync(`out/${n}.json`, "utf8")) as Artifact;
const nodes = urls.map((u) => ({ u, rpc: new Rpc(u) }));
const [from] = (await nodes[0]!.rpc.call<Address[]>("eth_accounts")) as [Address];
let same = true;
async function compare(name: string, method: string, tx: Record<string, unknown>): Promise<void> {
  const got = await Promise.all(nodes.map(async ({ u, rpc }) => {
    const r = await rpc.raw(method, method === "eth_call" ? [{ from, ...tx }, "latest"] : [{ from, ...tx }]).catch((e: Error) => ({ result: undefined, error: { message: e.message } }));
    return { u, v: r.error ? `error: ${r.error.message.slice(0, 60)}` : String(r.result).length > 80 ? keccak256(r.result as Hex).slice(0, 14) : String(r.result) };
  }));
  const groups = new Map<string, string[]>();
  for (const g of got) groups.set(g.v, [...(groups.get(g.v) ?? []), new URL(g.u).port]);
  if (groups.size > 1) same = false;
  console.log(`${groups.size === 1 ? "same  " : "DIFFER"} ${name} ${method}: ${[...groups].map(([v, p]) => `${v} (${p.length}${groups.size > 1 ? ": " + p.join(",") : ""})`).join(" | ")}`);
}
const GAS = toHex(16_000_000);
if (mode === "deploy") {
  for (const logn of [9n, 10n]) {
    const data = concatHex([load("FalconVerifier").bytecode, encodeAbiParameters([{ type: "uint256" }], [logn])]);
    await compare(`create Falcon verifier ${logn}`, "eth_call", { data, gas: GAS });
    await compare(`create Falcon verifier ${logn}`, "eth_estimateGas", { data });
  }
} else {
  const state = JSON.parse(readFileSync(`state/chain-${id}.json`, "utf8")) as ChainState;
  for (const scheme of ["Falcon-512", "Falcon-1024"] as SchemeName[]) {
    const s = SCHEMES[scheme], k = s.impl.keygen(new Uint8Array(randomBytes(s.seedBytes))), sk = generatePrivateKey(), verifier = state.verifiers[scheme]!;
    const abi = load("FalconVerifier").abi, d = bytesToHex(randomBytes(32)), sig = s.impl.sign(hexToBytes(d), k.secretKey), bad = sig.slice();
    bad[100]! ^= 1;
    for (const [n, g] of [["valid", sig], ["altered", bad]] as const) {
      const data = encodeFunctionData({ abi, functionName: "verify", args: [bytesToHex(k.publicKey), d, bytesToHex(g)] });
      await compare(`${scheme} ${n} signature`, "eth_call", { to: verifier, data, gas: GAS });
      await compare(`${scheme} ${n} signature`, "eth_estimateGas", { to: verifier, data });
    }
    const w = new Wallet("v3", load("HybridAccountV3"), Number(id), privateKeyToAccount(sk).address, [{ scheme, verifier, publicKey: k.publicKey }]);
    const h = w.setupDigest(), data = w.deployData({ ...(await ecdsa(sk, h)), pq: [bytesToHex(s.impl.sign(hexToBytes(h), k.secretKey))] });
    await compare(`create wallet with ${scheme}`, "eth_call", { data, gas: GAS });
    await compare(`create wallet with ${scheme}`, "eth_estimateGas", { data });
  }
}
console.log(same ? `all ${nodes.length} clients agree` : "clients disagree somewhere, see above");
