// Runs the whole wallet on a live chain, using the same code as the page. Refusals that need no
// transaction are asked of the chain with eth_call.
// usage: node scripts/check-live.ts CHAIN_ID [http://localhost:PORT] [v4|v3|compact]
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { bytesToHex, concatHex, formatEther, hexToBytes, parseEther, size, sliceHex, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import type { ChainState } from "../src/chains.ts";
import { Rpc } from "../src/rpc.ts";
import { SCHEMES, type SchemeName } from "../src/schemes.ts";
import { Wallet, ecdsa, payGas, type Artifact, type Kind, type Sigs } from "../src/wallet.ts";

const chainId = Number(process.argv[2]), app = process.argv[3] ?? "http://localhost:20221";
const rpc = new Rpc(`${app}/rpc/${chainId}`);
const state = ((await (await fetch(`${app}/api/config`)).json()) as ChainState[]).find((c) => c.chainId === chainId);
if (!state?.kind) throw new Error(`Chain ${chainId}: ${state?.reason ?? "not set up"}`);
const kind = (process.argv[4] as Kind | undefined) ?? state.kind;
const art = JSON.parse(readFileSync(`out/${{ v4: "HybridAccountV4", v3: "HybridAccountV3", compact: "HybridAccountCompact" }[kind]}.json`, "utf8")) as Artifact;
let pass = 0, total = 0;
const check = (name: string, ok: boolean): void => { total++; if (ok) pass++; console.log(`[${ok ? "PASS" : "FAIL"}] ${name}`); };
const post = (path: string, body: unknown, headers = {}): Promise<Response> => fetch(app + path, { method: "POST", headers, body: JSON.stringify(body) });
const faucet = async (to: Address, k: string): Promise<void> => {
  const r = await post(`/faucet/${chainId}`, { to, kind: k });
  if (!r.ok) throw new Error(await r.text());
};
const flip = (h: Hex, at: number): Hex => { const b = hexToBytes(h); b[at]! ^= 1; return bytesToHex(b); };

for (const m of ["eth_sendTransaction", "eth_accounts", "admin_nodeInfo", "debug_traceTransaction"]) check(`server refuses ${m}`, (await post(`/rpc/${chainId}`, { method: m })).status === 403);
check("server refuses another website", (await post(`/faucet/${chainId}`, {}, { origin: "http://evil.example" })).status === 403);

const sets = ([["ML-DSA-65"], ["ML-DSA-65", "SLH-DSA-128s"], ["ML-DSA-44", "ML-DSA-65", "SLH-DSA-128s"], ["Falcon-512"], ["Falcon-1024"]] as SchemeName[][]).filter((s) => s.every((n) => state.verifiers[n]));
for (const set of sets) {
  const ATTACK_GAS = payGas(kind, set);
  const label = `${kind} ECDSA + ${set.join(" + ")}`;
  const sk = generatePrivateKey(), fees = generatePrivateKey(), feeAddr = privateKeyToAccount(fees).address;
  const pairs = set.map((n) => SCHEMES[n].impl.keygen(new Uint8Array(randomBytes(SCHEMES[n].seedBytes))));
  const w = new Wallet(kind, art, chainId, privateKeyToAccount(sk).address, set.map((scheme, i) => ({
    scheme, publicKey: pairs[i]!.publicKey, verifier: kind === "compact" ? SCHEMES[scheme].precompile! : state.verifiers[scheme]!,
  })));
  const pq = (d: Hex): Hex[] => set.map((n, i) => bytesToHex(SCHEMES[n].impl.sign(hexToBytes(d), pairs[i]!.secretKey)));
  const sign = async (d: Hex): Promise<Sigs> => ({ ...(await ecdsa(sk, d)), pq: pq(d) });
  await faucet(feeAddr, "fees");
  const dep = await rpc.receipt(await rpc.send(fees, chainId, { data: w.deployData(kind !== "compact" ? await sign(w.setupDigest()) : undefined) }));
  check(`${label}: wallet created (gas ${BigInt(dep.gasUsed)})`, dep.status === "0x1");
  const account = dep.contractAddress!;
  await faucet(account, "wallet");

  const now = BigInt(Math.floor(Date.now() / 1000));
  const p = { to: privateKeyToAccount(generatePrivateKey()).address, value: parseEther("1.5"), deadline: now + 600n };
  const seq = await w.sequence(rpc, account), digest = w.digest(account, seq, p), g = await sign(digest), good = w.payData(p, g);
  const why = (data: Hex) => w.refusal(rpc, feeAddr, account, data);
  check(`${label}: chain accepts the valid payment in simulation`, (await why(good)) === null);

  const refused = async (name: string, data: Hex, want?: string): Promise<void> => {
    const r = await why(data).catch((e) => ({ name: String(e) }));
    check(`${label}: ${name} refused${r ? ` (${r.name})` : ""}`, r !== null && (!want || r.name === want));
  };
  await refused("changed amount", w.payData({ ...p, value: p.value + 1n }, g), "ClassicalAuthFailed");
  await refused("changed recipient", w.payData({ ...p, to: feeAddr }, g), "ClassicalAuthFailed");
  await refused("extended deadline", w.payData({ ...p, deadline: p.deadline + 1n }, g), "ClassicalAuthFailed");
  const late = { ...p, deadline: now - 60n };
  await refused("expired payment", w.payData(late, await sign(w.digest(account, seq, late))), "Expired");
  await refused("signature for another chain", w.payData(p, await sign(new Wallet(kind, art, chainId + 1, w.owner, w.keys).digest(account, seq, p))), "ClassicalAuthFailed");
  await refused("signature for another wallet", w.payData(p, await sign(w.digest(feeAddr, seq, p))), "ClassicalAuthFailed");
  await refused("signature for a later counter", w.payData(p, await sign(w.digest(account, seq + 1n, p))), "ClassicalAuthFailed");
  await refused("another ECDSA key", w.payData(p, { ...g, ...(await ecdsa(generatePrivateKey(), digest)) }), "ClassicalAuthFailed");
  for (let i = 0; i < set.length; i++) {
    for (const at of [0, size(g.pq[i]!) >> 1, size(g.pq[i]!) - 1]) {
      await refused(`${set[i]} signature with byte ${at} changed`, w.payData(p, { ...g, pq: g.pq.map((x, j) => (j === i ? flip(x, at) : x)) }), "QuantumAuthFailed");
    }
  }
  await refused("signature one byte short", w.payData(p, { ...g, pq: g.pq.map((x, j) => (j ? x : sliceHex(x, 0, size(x) - 1))) }));
  await refused("signature one byte long", w.payData(p, { ...g, pq: g.pq.map((x, j) => (j ? x : concatHex([x, "0x00"]))) }));
  if (kind === "compact") {
    const only = (keys: typeof w.keys, sigs: Hex[]): Hex => new Wallet(kind, art, chainId, w.owner, keys).payData(p, { ...g, pq: sigs });
    const first = w.keys[0]!, rest = w.keys.slice(1);
    await refused("no post-quantum signer listed", only([], []), "WrongSignerSet");
    if (set.length > 1) {
      await refused("last signer left out", only(w.keys.slice(0, -1), g.pq.slice(0, -1)), "WrongSignerSet");
      await refused("signers in another order", only([...w.keys].reverse(), [...g.pq].reverse()), "WrongSignerSet");
    }
    await refused("first signer listed twice", only([first, ...w.keys], [g.pq[0]!, ...g.pq]), "WrongSignerSet");
    const mine = SCHEMES["ML-DSA-65"], evil = mine.impl.keygen(new Uint8Array(randomBytes(32)));
    await refused("attacker's own valid key", only([{ scheme: "ML-DSA-65", verifier: mine.precompile!, publicKey: evil.publicKey }, ...rest],
      [bytesToHex(mine.impl.sign(hexToBytes(digest), evil.secretKey)), ...g.pq.slice(1)]), "WrongSignerSet");
    await refused("verifier replaced by an address with no code", only([{ ...first, verifier: feeAddr }, ...rest], g.pq), "QuantumAuthFailed");
    await refused("verifier replaced by the identity precompile", only([{ ...first, verifier: "0x0000000000000000000000000000000000000004" }, ...rest], g.pq), "QuantumAuthFailed");
    await refused("extra bytes after the last signature", concatHex([good, "0x00"]));
    await refused("payment cut short", sliceHex(good, 0, 224), "WrongSignerSet");
  }

  if (set.some((n) => n.startsWith("Falcon"))) await faucet(feeAddr, "fees"); // checked in Solidity, so several payments cost more than one grant

  // Attackers with real transactions: they hold the ECDSA key and the first i post-quantum keys.
  for (let i = 0; i < set.length; i++) {
    const wrong = pq(bytesToHex(randomBytes(32)));
    const data = w.payData(p, { ...g, pq: g.pq.map((x, j) => (j < i ? x : wrong[j]!)) }), r0 = await why(data);
    const r = await rpc.receipt(await rpc.send(fees, chainId, { to: account, data, gas: ATTACK_GAS }));
    check(`${label}: attacker holding ECDSA${set.slice(0, i).map((x) => " + " + x).join("")} stopped at ${set[i]} in block ${Number(r.blockNumber)}`,
      r.status === "0x0" && r0?.name === "QuantumAuthFailed" && r0.signer === i && (await rpc.balance(p.to)) === 0n);
  }
  const paid = await rpc.receipt(await rpc.send(fees, chainId, { to: account, data: good }));
  check(`${label}: payment arrives in block ${Number(paid.blockNumber)} (gas ${BigInt(paid.gasUsed)})`, paid.status === "0x1" && (await rpc.balance(p.to)) === p.value);
  const again = await rpc.receipt(await rpc.send(fees, chainId, { to: account, data: good, gas: ATTACK_GAS }));
  check(`${label}: same payment sent twice is refused`, again.status === "0x0" && (await rpc.balance(p.to)) === p.value);
  check(`${label}: balance is exactly 25 - 1.5`, (await rpc.balance(account)) === parseEther("23.5"));
  check(`${label}: counter moved by one`, (await w.sequence(rpc, account)) === seq + 1n);
  console.log(`  fee account has ${formatEther(await rpc.balance(feeAddr))} XDC left`);
}
console.log(`chain ${chainId} ${kind}: ${pass}/${total} passed`);
process.exit(pass === total ? 0 : 1);
