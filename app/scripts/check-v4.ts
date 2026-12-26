// Runs the V4 protections (daily limit, held payments, freeze, escape) on a live chain, with the page's own code.
// usage: node scripts/check-v4.ts CHAIN_ID [http://localhost:PORT] [--wait]
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { bytesToHex, hexToBytes, keccak256, parseEther, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import type { ChainState } from "../src/chains.ts";
import { Rpc } from "../src/rpc.ts";
import { SCHEMES, type SchemeName } from "../src/schemes.ts";
import { DEFAULT_CHANNEL, KIND, NO_ENTRY_POINT, Wallet, configHash, ecdsa, type Artifact, type Key, type KeySet, type Sigs } from "../src/wallet.ts";

const chainId = Number(process.argv[2]), app = process.argv[3] ?? "http://localhost:20221", rpc = new Rpc(`${app}/rpc/${chainId}`);
const state = ((await (await fetch(`${app}/api/config`)).json()) as ChainState[]).find((c) => c.chainId === chainId);
if (state?.kind !== "v4") throw new Error(`Chain ${chainId} is not set up for V4`);
const art = (n: string): Artifact => JSON.parse(readFileSync(`out/${n}.json`, "utf8")) as Artifact;
let pass = 0, total = 0;
const check = (name: string, ok: boolean, more = ""): void => { total++; if (ok) pass++; console.log(`[${ok ? "PASS" : "FAIL"}] ${name}${more ? `  ${more}` : ""}`); };
const faucet = async (to: Address, kind: string): Promise<void> => {
  const r = await fetch(`${app}/faucet/${chainId}`, { method: "POST", body: JSON.stringify({ to, kind }) });
  if (!r.ok) throw new Error(await r.text());
};
interface Full extends KeySet { sign(d: Hex): Promise<Sigs> }
const makeKey = (scheme: SchemeName): { key: Key; sign: (d: Hex) => Hex } => {
  const k = SCHEMES[scheme].impl.keygen(new Uint8Array(randomBytes(SCHEMES[scheme].seedBytes)));
  return { key: { scheme, verifier: state.verifiers[scheme]!, publicKey: k.publicKey }, sign: (d) => bytesToHex(SCHEMES[scheme].impl.sign(hexToBytes(d), k.secretKey)) };
};
const main = (["ML-DSA-65", "ML-DSA-44", "Falcon-512", "Falcon-1024"] as SchemeName[]).find((n) => state.verifiers[n])!; // what this chain can check
const makeSet = (): Full => {
  const sk = generatePrivateKey(), k = makeKey(main);
  return { owner: privateKeyToAccount(sk).address, keys: [k.key], sign: async (d) => ({ ...(await ecdsa(sk, d)), pq: [k.sign(d)] }) };
};
const now = (): bigint => BigInt(Math.floor(Date.now() / 1000));
const me = makeSet(), esc = makeSet(), ice = makeKey(state.verifiers["SLH-DSA-128s"] ? "SLH-DSA-128s" : main);
const fees = generatePrivateKey(), from = privateKeyToAccount(fees).address, to = privateKeyToAccount(generatePrivateKey()).address;
let w = new Wallet("v4", art("HybridAccountV4"), chainId, me.owner, me.keys);
const a = w.futureAddress(state.deployer!, 0);
await faucet(from, "fees");
await faucet(a, "wallet"); // money first, wallet second
const dep = await rpc.receipt(await rpc.send(fees, chainId, { to: state.deployer!, data: w.deployWithProofData(art("HybridDeployer").abi, 0, await me.sign(w.setupDigest())) }));
check("V4 wallet created at the address known before", dep.status === "0x1" && (await rpc.call<Hex>("eth_getCode", [a, "latest"])).length === (art("HybridAccountV4") as Artifact & { deployedBytecode: Hex }).deployedBytecode.length, `gas ${BigInt(dep.gasUsed)}`);
check("configId equals the page's", (await w.read<Hex>(rpc, a, "configId")) === w.config());
if (BigInt(await rpc.call<Hex>("eth_gasPrice")) > 100_000_000_000n) await faucet(from, "fees");

const auth = async (kind: number, payload: Hex, channel = 1n) => {
  const deadline = now() + 600n, seq = await w.sequence(rpc, a, channel);
  return { channel, deadline, sigs: await me.sign(w.authDigest(a, kind, channel, seq, deadline, payload)) };
};
const why = async (data: Hex): Promise<string> => (await w.refusal(rpc, from, a, data))?.name ?? "accepted";
const send = async (name: string, data: Hex) => {
  const r = await rpc.receipt(await rpc.send(fees, chainId, { to: a, data }));
  check(name, r.status === "0x1", `gas ${BigInt(r.gasUsed)}`);
  return r;
};
const payment = async (value: bigint, channel = 0n): Promise<Hex> => {
  const p = { to, value, deadline: now() + 600n };
  return w.payData(p, await me.sign(w.digest(a, await w.sequence(rpc, a, channel), p)));
};
const refused = async (name: string, data: Hex, want: string): Promise<void> => { const r = await why(data); check(name, r === want, r); };
const X = parseEther;

await send("payment without a limit", await payment(X("1")));
await send("daily limit of 5 XDC works at once", w.setCapData(DEFAULT_CHANNEL, X("5"), await auth(KIND.SET_CAP, Wallet.capPayload(DEFAULT_CHANNEL, X("5")))));
await refused("6 XDC is over the limit", await payment(X("6")), "OverCap");
await send("4 XDC is inside the limit", await payment(X("4")));
await refused("2 XDC more is over the limit", await payment(X("2")), "OverCap");
await send("raising the limit is accepted", w.setCapData(DEFAULT_CHANNEL, X("50"), await auth(KIND.SET_CAP, Wallet.capPayload(DEFAULT_CHANNEL, X("50")))));
check("but the old limit still holds", (await w.read<bigint>(rpc, a, "capOf", [DEFAULT_CHANNEL])) === X("5"));
check("the page recognises the waiting limit", (await w.read<readonly [Hex, bigint, bigint]>(rpc, a, "pendingCap", [DEFAULT_CHANNEL]))[0] === Wallet.capWaiting(X("50")));
await refused("and cannot be raised early", w.applyCapData(DEFAULT_CHANNEL, X("50")), "NotReady");

const schedule = async (value: bigint, at: bigint): Promise<Hex> => w.scheduleData({ to, value }, at, await auth(KIND.SCHEDULE, Wallet.schedulePayload({ to, value }, at), 0n));
await refused("10 XDC held 10 minutes is over the limit", await schedule(X("10"), now() + 600n), "OverCap");
const at1 = now() + 3900n;
await send("10 XDC held 65 minutes is accepted", await schedule(X("10"), at1));
const id1 = await w.read<bigint>(rpc, a, "scheduledCount");
await refused("it cannot be sent early", w.releaseData(id1, { to, value: X("10") }), "NotReady");
await send("it can be undone", w.cancelScheduledData(id1, await auth(KIND.CANCEL_SCHEDULED, `0x${id1.toString(16).padStart(64, "0")}`)));
await refused("an undone payment cannot be sent", w.releaseData(id1, { to, value: X("10") }), "NoSuchPayment");
const at2 = now() + 12n;
await send("0.5 XDC held 12 seconds is accepted", await schedule(X("0.5"), at2));
const id2 = await w.read<bigint>(rpc, a, "scheduledCount");
await refused("the amount of a held payment is fixed", w.releaseData(id2, { to, value: X("0.6") }), "NoSuchPayment");
for (let i = 0; i < 40 && (await why(w.releaseData(id2, { to, value: X("0.5") }))) === "NotReady"; i++) await new Promise((f) => setTimeout(f, 1000));
await send("it is sent after its time", w.releaseData(id2, { to, value: X("0.5") }));
check("recipient has exactly 5.5 XDC", (await rpc.balance(to)) === X("5.5"));

const d = w.freezeSetupDigest(a, ice.key, esc), fp = Wallet.freezePayload(ice.key, esc);
await refused("a freeze key that cannot sign is refused", w.setFreezeData(ice.key, ice.sign(fp), esc, await esc.sign(d), await auth(KIND.SET_FREEZE, fp)), "FreezeAuthFailed");
await send("freeze key and escape keys proposed", w.setFreezeData(ice.key, ice.sign(d), esc, await esc.sign(d), await auth(KIND.SET_FREEZE, fp)));
const setup = { verifier: ice.key.verifier, keyHash: keccak256(ice.key.publicKey), escape: configHash(esc) };
check("the page recognises the waiting set-up", (await w.read<readonly [Hex, bigint, bigint]>(rpc, a, "pendingFreeze"))[0] === Wallet.freezeWaiting(setup));
await refused("they do not work before the one-hour wait", w.applyFreezeData(setup), "NotReady");
await refused("the freeze key does nothing yet", w.freezeData(ice.key.publicKey, ice.sign(w.freezeDigest(a, 0n))), "NoFreezeKey");
await send("a channel limit of 5 XDC beside the wallet's", w.setCapData(7n, X("5"), await auth(KIND.SET_CAP, Wallet.capPayload(7n, X("5")))));
const side = { to, value: X("4") }, soon = now() + 60n;
await refused("does not add to the wallet's limit", w.scheduleData(side, soon, await auth(KIND.SCHEDULE, Wallet.schedulePayload(side, soon), 7n)), "OverCap");
if (!process.argv.includes("--wait")) {
  console.log(`chain ${chainId} v4 protections: ${pass}/${total} passed. Freeze and escape need the one-hour wait: run again with --wait.`);
  process.exit(pass === total ? 0 : 1);
}
console.log("waiting one hour for the freeze set-up and the higher limit");
const wait = async (data: Hex): Promise<void> => { for (let i = 0; i < 150 && (await why(data).catch(() => "NotReady")) === "NotReady"; i++) await new Promise((f) => setTimeout(f, 30_000)); };
await wait(w.applyCapData(DEFAULT_CHANNEL, X("50")));
await send("the higher limit is applied after an hour", w.applyCapData(DEFAULT_CHANNEL, X("50")));
check("and holds", (await w.read<bigint>(rpc, a, "capOf", [DEFAULT_CHANNEL])) === X("50"));
await wait(w.applyFreezeData(setup));
await send("freeze key and escape keys set after an hour", w.applyFreezeData(setup));
await refused("escape is refused while not frozen", w.escapeData(esc, await esc.sign(w.rotationProofDigest(a, esc))), "NotFrozen");
const cold = ice.sign(w.freezeDigest(a, await w.read<bigint>(rpc, a, "freezeNonce")));
await send("the freeze key alone freezes the wallet", w.freezeData(ice.key.publicKey, cold));
await refused("a frozen wallet pays nothing", await payment(X("0.1")), "IsFrozen");
const bad = makeSet();
await refused("other keys cannot escape", w.escapeData(bad, await bad.sign(w.rotationProofDigest(a, bad))), "NotEscapeSet");
await send("the escape keys take over", w.escapeData(esc, await esc.sign(w.rotationProofDigest(a, esc))));
const p = { to, value: X("0.1"), deadline: now() + 600n };
await refused("the old keys are dead", w.payData(p, await me.sign(w.digest(a, await w.sequence(rpc, a), p))), "ClassicalAuthFailed");
w = new Wallet("v4", w.art, chainId, esc.owner, esc.keys, NO_ENTRY_POINT, 1n);
check("configId after escape equals the page's", (await w.read<Hex>(rpc, a, "configId")) === w.config() && configHash(esc) !== configHash(me));
await send("the new keys can pay", w.payData(p, await esc.sign(w.digest(a, await w.sequence(rpc, a), p))));
await refused("an old freeze signature does not work twice", w.freezeData(ice.key.publicKey, cold), "FreezeAuthFailed");
console.log(`chain ${chainId} v4 protections: ${pass}/${total} passed`);
process.exit(pass === total ? 0 : 1);
