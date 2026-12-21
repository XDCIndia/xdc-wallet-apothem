// Page controller: keys, payments, the attack test, key changes and recovery, and feeding live blocks to the scene.
import { bytesToHex, formatEther, fromRlp, getAddress, hexToBytes, isAddress, keccak256, parseEther, size, sliceHex, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { Rpc } from "../src/rpc.ts";
import { SCHEMES, deprecatedIn, type SchemeName } from "../src/schemes.ts";
import type { ChainState } from "../src/chains.ts";
import { KIND, MIN_RECOVERY_DELAY, NO_ENTRY_POINT, Wallet, configHash, ecdsa, payGas, type Artifact, type Key, type KeySet, type Kind, type Sigs } from "../src/wallet.ts";
import { ecdsaKey, feesKey, fromWords, newSecret, schemeSeed, toWords } from "../src/backup.ts";
import { xdcForm } from "../src/address.ts";
import { ChainScene, type BlockInfo, type Cert } from "./scene.ts";
import type { Done, Job } from "./signer.worker.ts";
import artifacts from "virtual:wallet";

type PQ = { scheme: SchemeName; seed: Hex; verifier: Address }[];
interface Saved {
  chainId: number; kind: Kind; ecdsa: Hex; fees: Hex; pq: PQ; account?: Address;
  /** Wallets made since v4: the 32-byte secret behind the 24 backup words, the wallet index, and the key generation. */
  secret?: Hex; index?: number; generation?: number;
  /** v3: signer changes applied on the chain so far, as HybridAccountV3.epoch. */
  epoch?: number;
  /** Hash of block 0 when the wallet was made: a different one now means the chain was reset. */
  genesis?: Hex;
  /** False while the wallet has an address but no code yet (it is created on first use). */
  deployed?: boolean;
  /** Keys proposed by a key change or a recovery, kept until they are applied. */
  next?: { ecdsa: Hex; pq: PQ; generation: number; recovery?: boolean };
}
/** What "Turn on recovery" downloads. Keep it apart from the wallet backup. */
interface RecoveryKit { recoveryKit: 1; chainId: number; account: Address; words: string; schemes: SchemeName[]; verifiers: Address[] }
interface Row { text: string; ok: boolean; note: string; block?: number }

const $ = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T;
const arts = artifacts as unknown as Record<Kind | "deployer", Artifact>;
const ADMIN = 1n; // key changes and recovery use their own channel, so they never hold up a payment
const now = (): bigint => BigInt(Math.floor(Date.now() / 1000));
const when = (t: bigint): string => new Date(Number(t) * 1000).toLocaleString();
const short = (a: string): string => `${a.slice(0, 8)}…${a.slice(-6)}`;
const num = (n: number | bigint): string => n.toLocaleString("en-US");
const message = (e: unknown): string => (e instanceof Error ? e.message : String(e));
const chosen = (): SchemeName[] => document.querySelector<HTMLInputElement>("[name=set]:checked")!.value.split(",") as SchemeName[];

let chain: ChainState;
let chainId = 0;
let rpc: Rpc;
let saved: Saved | undefined;
let balance = 0n;
let busy = false;
let rows: Row[] = [];

// ------------------------------------------------------------------ worker
const worker = new Worker("signer.js", { type: "module" });
const jobs = new Map<number, { ok: (d: Done) => void; no: (e: Error) => void }>();
let nextJob = 0;
worker.onmessage = (e: MessageEvent<Done>) => {
  const j = jobs.get(e.data.id);
  jobs.delete(e.data.id);
  if (e.data.error) j?.no(new Error(e.data.error)); else j?.ok(e.data);
};
worker.onerror = () => {
  for (const j of jobs.values()) j.no(new Error("The signing worker stopped. Reload the page."));
  jobs.clear();
};
const ask = (scheme: SchemeName, seed: Hex, msg?: Hex): Promise<Done> => new Promise((ok, no) => {
  const id = ++nextJob;
  jobs.set(id, { ok, no });
  worker.postMessage({ id, scheme, seed: hexToBytes(seed), ...(msg ? { msg: hexToBytes(msg) } : {}) } satisfies Job);
});

// ----------------------------------------------------------------- storage
const slot = (): string => `xdc-quantum-wallet-${chainId}`;
function store(): void {
  try {
    if (saved) localStorage.setItem(slot(), JSON.stringify(saved)); else localStorage.removeItem(slot());
  } catch { say("This browser will not store keys. Download a backup before you close the page.", true); }
}
function parseSaved(text: string): Saved {
  const notOurs = "That file is not a backup of this wallet.";
  let s: Saved;
  try { s = JSON.parse(text) as Saved; } catch { throw new Error(notOurs); }
  const hex = (v: unknown, n: number): boolean => typeof v === "string" && new RegExp(`^0x[0-9a-f]{${n * 2}}$`, "i").test(v);
  if (s && typeof s === "object") s.kind ??= "v3"; // backups made before there were two kinds
  const keys = (pq: unknown): boolean => Array.isArray(pq) && pq.length > 0
    && (pq as PQ).every((k) => Object.hasOwn(SCHEMES, k.scheme) && hex(k.seed, SCHEMES[k.scheme].seedBytes) && isAddress(k.verifier));
  const ok = s && typeof s.chainId === "number" && (s.kind === "v3" || s.kind === "compact") && hex(s.ecdsa, 32) && hex(s.fees, 32) && keys(s.pq)
    && (s.account === undefined || isAddress(s.account)) && (s.secret === undefined || hex(s.secret, 32)) && (s.genesis === undefined || hex(s.genesis, 32))
    && (s.next === undefined || (hex(s.next.ecdsa, 32) && keys(s.next.pq)));
  if (!ok) throw new Error(notOurs);
  return s;
}

// ---------------------------------------------------------------------- ui
const scene = new ChainScene($("gl"), $("gates"));
function say(text: string, bad = false): void {
  $("status").textContent = text;
  $("status").classList.toggle("bad", bad);
  if (bad || busy) $("status").scrollIntoView({ block: "nearest" }); // on a phone the message can be below the screen
}
function log(r: Row): void {
  rows = [r, ...rows].slice(0, 20);
  $("log").hidden = false;
  $("rows").replaceChildren(...rows.map((x) => {
    const li = document.createElement("li"), t = document.createElement("span"), n = document.createElement("small");
    t.textContent = x.text;
    if (!x.ok) t.className = "no";
    n.textContent = x.note;
    li.append(t);
    if (x.block) {
      const b = document.createElement("button"), at = x.block;
      b.className = "text";
      b.textContent = `Block ${at}`;
      b.onclick = () => void showBlock(at);
      li.append(b);
    }
    li.append(n);
    return li;
  }));
}
function setBusy(on: boolean): void {
  busy = on;
  for (const b of document.querySelectorAll<HTMLButtonElement | HTMLInputElement>("aside button:not(.text), [name=set]")) b.disabled = on;
}
async function guarded(work: () => Promise<void>): Promise<void> {
  if (busy) return;
  setBusy(true);
  try { await work(); } catch (e) { say(message(e), true); } finally {
    setBusy(false);
    adminAt = 0;
    await refresh().catch(() => undefined);
  }
}
function render(): void {
  $("create").hidden = (!!saved?.account && saved.deployed !== false) || !chain.kind;
  $("watch").hidden = !!chain.kind;
  $("why").textContent = chain.reason;
  $("wallet").hidden = !saved?.account;
  $("keys").hidden = !saved?.account;
  const admin = !!saved?.account && saved.kind === "v3" && saved.deployed !== false;
  $("change").hidden = !admin;
  $("recovery").hidden = !admin;
  $("early").hidden = !counterfactual() || !!saved;
  $("showWords").hidden = !saved?.secret;
  $("phraseNote").hidden = !saved?.secret;
  $("phraseNote").textContent = "Your 24 backup words bring back every key and this wallet's address. After a key change done by recovery, keep the backup file as well: the old words no longer find the wallet.";
  $("future").hidden = !saved?.account || saved.deployed !== false;
  if (saved?.account) $("future").textContent = `Your wallet address, before the wallet exists: ${saved.account} (${xdcForm(saved.account)}). You can receive XDC at it now.`;
  $("make").textContent = saved?.deployed === false ? "Create the wallet at this address" : "Create test wallet";
  if (!chain.kind) { scene.setGates([]); return; }
  scene.setGates(["ECDSA", ...(saved?.pq.map((k) => k.scheme) ?? chosen())]);
  if (!saved?.account) return;
  const pq = saved.pq;
  $("addr").textContent = short(saved.account);
  $<HTMLSelectElement>("stolen").replaceChildren(...pq.map((_, i) => new Option(["ECDSA", ...pq.slice(0, i).map((k) => k.scheme)].join(" and "), String(i))));
}
async function refresh(): Promise<void> {
  if (!saved?.account) return;
  balance = await rpc.balance(saved.account);
  const [whole, part = ""] = formatEther(balance).split(".");
  $("balance").textContent = `${num(BigInt(whole!))}${part ? "." + part.slice(0, 4) : ""} XDC`;
  await refreshAdmin();
}
const ZERO: Hex = `0x${"00".repeat(32)}`;
/** Pending key change and recovery, read from the wallet. */
let adminAt = 0;
async function refreshAdmin(force = false): Promise<void> {
  const s = saved;
  if (!s?.account || s.kind !== "v3" || s.deployed === false) return;
  if (!force && Date.now() - adminAt < 15_000) return; // a few calls, not on every block
  adminAt = Date.now();
  const w = await walletOf(s), a = s.account;
  const [pc, pr, rc] = await Promise.all([w.read<Hex>(rpc, a, "pendingConfig"), w.read<Hex>(rpc, a, "pendingRecovery"), w.read<Hex>(rpc, a, "recoveryConfig")]);
  const rot = pc !== ZERO, rec = pr !== ZERO, t = now();
  const rotAt = rot ? await w.read<bigint>(rpc, a, "pendingReadyAt") : 0n, recAt = rec ? await w.read<bigint>(rpc, a, "recoveryReadyAt") : 0n;
  const mine = !!s.next && !s.next.recovery && pc === configHash(await setOf(s.next.ecdsa, s.next.pq));
  $("applyRot").hidden = !rot || !mine;
  (($("applyRot") as HTMLButtonElement).disabled) = busy || t < rotAt;
  $("cancelRot").hidden = !rot || !!s.next?.recovery;
  $("propose").hidden = rot;
  $("changeNote").textContent = rot
    ? `A key change is waiting. It can be applied from ${when(rotAt)}.${mine ? "" : " These are not keys this browser proposed: cancel it unless you made it elsewhere."}`
    : "Replace every key of this wallet. The change waits one hour, and until then your current keys can cancel it. Payments signed before the change stop working after it.";
  const ours = !!s.next?.recovery;
  $("recOn").hidden = rec || ours;
  $("recOn").textContent = rc === ZERO ? "Turn on recovery" : "Replace the recovery keys";
  $("recStop").hidden = !rec || ours;
  $("recFinish").hidden = !rec || !ours;
  (($("recFinish") as HTMLButtonElement).disabled) = busy || t < recAt;
  $("recNote").textContent = rec
    ? ours ? `Your recovery is waiting. It can be finished from ${when(recAt)}, unless the wallet's current keys stop it.`
      : `Someone started a recovery of this wallet. It takes over from ${when(recAt)}. If that was not you, stop it now, then replace the recovery keys.`
    : rc === ZERO ? "Off. Without recovery, losing one key locks the wallet. With it, a second set of keys can take over after 7 days, and your current keys can stop that."
      : "On. Your recovery keys can take over after a 7-day wait that your current keys can stop.";
  if (rec && !ours) say("Someone started a recovery of this wallet. Open Recovery to stop it.", true);
}

// ----------------------------------------------------------------- actions
async function faucet(to: Address, kind: "fees" | "wallet"): Promise<{ block: number }> {
  const r = await fetch(`/faucet/${chainId}`, { method: "POST", body: JSON.stringify({ to, kind }) });
  const j = (await r.json()) as { block: number; error?: string };
  if (!r.ok) throw new Error(j.error ?? "The faucet did not answer.");
  return j;
}
async function signPQ(keys: Saved["pq"], digest: Hex, each?: (i: number) => void): Promise<Hex[]> {
  const out: Hex[] = [];
  for (const [i, k] of keys.entries()) {
    if (k.scheme.startsWith("SLH")) say(`Signing with ${k.scheme}. This one can take several seconds.`);
    out.push(bytesToHex((await ask(k.scheme, k.seed, digest)).sig!));
    each?.(i);
  }
  return out;
}
async function keysOf(pq: PQ): Promise<Key[]> {
  const keys: Key[] = [];
  for (const k of pq) keys.push({ scheme: k.scheme, verifier: k.verifier, publicKey: (await ask(k.scheme, k.seed)).publicKey! });
  return keys;
}
async function setOf(e: Hex, pq: PQ): Promise<KeySet> { return { owner: privateKeyToAccount(e).address, keys: await keysOf(pq) }; }
async function walletOf(s: Saved, configId?: Hex): Promise<Wallet> {
  return new Wallet(s.kind, arts[s.kind], s.chainId, privateKeyToAccount(s.ecdsa).address, await keysOf(s.pq), NO_ENTRY_POINT, BigInt(s.epoch ?? 0), configId);
}
/** Every signature of a key set over `d`. */
async function signAll(e: Hex, pq: PQ, d: Hex): Promise<Sigs> { return { ...(await ecdsa(e, d)), pq: await signPQ(pq, d) }; }
/** The keys of generation `g` from the backup secret, or fresh random ones for wallets made before backup words. */
async function generation(s: { secret?: Hex; index?: number }, schemes: SchemeName[], g: number): Promise<{ ecdsa: Hex; pq: PQ }> {
  const pq: PQ = [];
  for (const scheme of schemes) {
    const verifier = chain.verifiers[scheme];
    if (!verifier) throw new Error(`This chain cannot check ${scheme}.`);
    const n = SCHEMES[scheme].seedBytes;
    pq.push({ scheme, verifier, seed: s.secret ? await schemeSeed(hexToBytes(s.secret), scheme, n, s.index ?? 0, g) : bytesToHex(crypto.getRandomValues(new Uint8Array(n))) });
  }
  return { ecdsa: s.secret ? await ecdsaKey(hexToBytes(s.secret), s.index ?? 0, g) : generatePrivateKey(), pq };
}
/** Tops up the fee account when it could not pay for `gas`. */
async function ensureFees(s: Saved, gas: bigint): Promise<void> {
  const a = privateKeyToAccount(s.fees).address;
  if ((await rpc.balance(a)) >= (BigInt(await rpc.call<Hex>("eth_gasPrice")) * gas * 12n) / 10n) return;
  say("Getting test XDC for network fees");
  await faucet(a, "fees");
}
const gasFor = (s: Saved): bigint => payGas(s.kind, s.pq.map((k) => k.scheme));

/** v3 with a HybridDeployer: keys from new backup words and the address they will have, before anything is sent. */
async function plan(secret: Uint8Array, schemes: SchemeName[]): Promise<Saved> {
  const sx = bytesToHex(secret), keys = await generation({ secret: sx, index: 0 }, schemes, 0);
  const s: Saved = { chainId, kind: "v3", ...keys, fees: await feesKey(secret, 0), secret: sx, index: 0, generation: 0, epoch: 0, deployed: false, ...(chain.genesis ? { genesis: chain.genesis } : {}) };
  s.account = (await walletOf(s)).futureAddress(chain.deployer!, 0);
  return s;
}
const counterfactual = (): boolean => chain.kind === "v3" && !!chain.deployer;

/** Creates a planned wallet at its address, through the HybridDeployer. Any money sent there first is kept. */
async function deployPlanned(s: Saved): Promise<void> {
  const w = await walletOf(s);
  if (w.futureAddress(chain.deployer!, s.index ?? 0) !== s.account) throw new Error("These keys belong to another address. Nothing was sent.");
  await ensureFees(s, 16_500_000n);
  const d = w.setupDigest();
  say("Signing with every key to create the wallet");
  const proof = await signAll(s.ecdsa, s.pq, d);
  say("Creating the wallet at its address");
  const r = await rpc.receipt(await rpc.send(s.fees, chainId, { to: chain.deployer!, data: w.deployWithProofData(arts.deployer.abi, s.index ?? 0, proof) }));
  if (r.status !== "0x1" || (await rpc.call<Hex>("eth_getCode", [s.account!, "latest"])) === "0x") throw new Error("The chain refused to create the wallet.");
  s.deployed = true;
  store();
  log({ text: "Wallet created at its address", ok: true, note: `${num(BigInt(r.gasUsed))} gas. Every key was tested first.`, block: Number(r.blockNumber) });
}

async function create(early = false): Promise<void> {
  say("Making your keys in this browser");
  if (!saved && counterfactual()) {
    saved = await plan(newSecret(), chosen());
    store(); // before anything is sent, so a closed tab cannot lose the keys
    render();
    if (early) { say(`Your wallet address is ready. You can receive XDC at it now; the wallet is created on your first payment.`); return; }
  }
  if (saved?.deployed === false) {
    await deployPlanned(saved);
    render();
    say("Adding 25 test XDC");
    await faucet(saved.account!, "wallet");
    say("Your wallet is ready. Write down your 24 backup words: Keys and backup, Show backup words.");
    return;
  }
  saved ??= {
    chainId, kind: chain.kind!, ecdsa: generatePrivateKey(), fees: generatePrivateKey(), ...(chain.genesis ? { genesis: chain.genesis } : {}),
    pq: chosen().map((scheme) => {
      const verifier = chain.verifiers[scheme];
      if (!verifier) throw new Error(`This chain cannot check ${scheme}.`);
      return { scheme, seed: bytesToHex(crypto.getRandomValues(new Uint8Array(SCHEMES[scheme].seedBytes))), verifier };
    }),
  };
  store(); // before anything is sent, so a closed tab cannot lose the keys
  const s = saved, w = await walletOf(s), from = privateKeyToAccount(s.fees).address;
  await ensureFees(s, s.kind === "v3" ? 16_500_000n : 1_400_000n);
  let proof: Sigs | undefined;
  if (s.kind === "v3") {
    const d = w.setupDigest();
    proof = { ...(await ecdsa(s.ecdsa, d)), pq: await signPQ(s.pq, d) };
  }
  say("Creating the wallet on the chain");
  const r = await rpc.receipt(await rpc.send(s.fees, chainId, { data: w.deployData(proof) }));
  if (r.status !== "0x1" || !r.contractAddress) throw new Error("The chain refused to create the wallet.");
  const account = getAddress(r.contractAddress);
  if (s.kind === "compact") {
    // This contract cannot test its own keys, so prove them with a simulated payment before any money goes in.
    say("Testing every key on the new wallet");
    const p = { to: account, value: 0n, deadline: BigInt(Math.floor(Date.now() / 1000) + 600) }, d = w.digest(account, 0n, p);
    const no = await w.refusal(rpc, from, account, w.payData(p, { ...(await ecdsa(s.ecdsa, d)), pq: await signPQ(s.pq, d) }));
    if (no) throw new Error(`The new wallet failed its key test (${no.name}), so no money was put in.`);
  }
  s.account = account;
  store();
  log({ text: "Wallet created", ok: true, note: `${num(BigInt(r.gasUsed))} gas. Every key was tested first.`, block: Number(r.blockNumber) });
  render();
  say("Adding 25 test XDC");
  await faucet(account, "wallet");
  say("Your wallet is ready.");
}

async function pay(to: Address, value: bigint, stolen?: number): Promise<void> {
  const s = saved!, account = s.account!, attack = stolen !== undefined;
  if (s.deployed === false) await deployPlanned(s); // created on first use
  if (s.next?.recovery) throw new Error("This wallet waits for a recovery. Its new keys can pay once the recovery is finished.");
  const flight = scene.launch();
  try {
    await ensureFees(s, gasFor(s));
    const w = await walletOf(s), p = { to, value, deadline: BigInt(Math.floor(Date.now() / 1000) + (attack ? 120 : 600)) };
    const digest = w.digest(account, await w.sequence(rpc, account), p);
    say(attack ? "Pretending those keys are broken: signing with them and guessing the rest" : "Signing with every key");
    const ec = await ecdsa(s.ecdsa, digest);
    flight.signed(0);
    let pq: Hex[];
    if (attack) {
      // Real signatures for the broken keys. For the others, well-formed signatures over the wrong
      // message: the best available without the key, and useless to anyone who copies them.
      const wrong = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
      pq = [...(await signPQ(s.pq.slice(0, stolen), digest, (i) => flight.signed(i + 1))), ...(await signPQ(s.pq.slice(stolen), wrong))];
    } else pq = await signPQ(s.pq, digest, (i) => flight.signed(i + 1));
    const data = w.payData(p, { ...ec, pq });
    const why = await w.refusal(rpc, privateKeyToAccount(s.fees).address, account, data);
    if (why && !attack) throw new Error(`The wallet would refuse this payment (${why.name}). Nothing was sent.`);
    say("Sent. Waiting for a block");
    const r = await rpc.receipt(await rpc.send(s.fees, chainId, { to: account, data, ...(attack ? { gas: gasFor(s) } : {}) }));
    const block = Number(r.blockNumber), gas = `${num(BigInt(r.gasUsed))} gas`, amount = `${formatEther(value)} XDC`;
    if (r.status === "0x1") {
      await flight.pass(block);
      log({ text: attack ? `Attack succeeded: ${amount} taken` : `Sent ${amount} to ${short(to)}`, ok: !attack, note: `${gas}. The chain checked ${s.pq.length + 1} signatures.`, block });
      say(attack ? "The attack worked. That should never happen, so please report it." : `${amount} arrived in block ${block}.`, attack);
    } else {
      const at = why?.name === "QuantumAuthFailed" && why.signer !== undefined ? why.signer + 1 : 0;
      await flight.stop(at);
      const gate = at ? s.pq[at - 1]!.scheme : (why?.name ?? "the contract");
      log({ text: attack ? `Theft of ${amount} blocked` : "Payment refused", ok: attack, note: `Stopped at ${gate}. ${gas}, paid by the sender.`, block });
      say(attack ? `Blocked at ${gate}. The chain rejected it in block ${block} and no XDC left the wallet.` : `Refused at ${gate}.`, !attack);
    }
  } catch (e) { flight.abort(); throw e; }
}

// ----------------------------------------------------- key changes and recovery
/** Signs `kind` over `payload` with the current keys, on the admin channel. */
async function adminAuth(w: Wallet, s: Saved, kind: number, payload: Hex): Promise<{ channel: bigint; deadline: bigint; sigs: Sigs }> {
  const deadline = now() + 900n, seq = await w.sequence(rpc, s.account!, ADMIN);
  return { channel: ADMIN, deadline, sigs: await signAll(s.ecdsa, s.pq, w.authDigest(s.account!, kind, ADMIN, seq, deadline, payload)) };
}
/** Simulates, then sends a call to the wallet from the fee key. */
async function admin(s: Saved, w: Wallet, data: Hex, what: string): Promise<number> {
  await ensureFees(s, 2n * gasFor(s));
  const why = await w.refusal(rpc, privateKeyToAccount(s.fees).address, s.account!, data);
  if (why) throw new Error(`The wallet would refuse this (${why.name}). Nothing was sent.`);
  const r = await rpc.receipt(await rpc.send(s.fees, chainId, { to: s.account!, data }));
  if (r.status !== "0x1") throw new Error(`The chain refused: ${what}.`);
  log({ text: what, ok: true, note: `${num(BigInt(r.gasUsed))} gas`, block: Number(r.blockNumber) });
  return Number(r.blockNumber);
}

async function proposeRotation(): Promise<void> {
  const s = saved!, w = await walletOf(s), g = (s.generation ?? 0) + 1;
  const schemes = $<HTMLSelectElement>("rotset").value.split(",") as SchemeName[];
  say("Making the new keys");
  s.next = { ...(await generation(s, schemes, g)), generation: g };
  store(); // the new keys are kept before anything is sent
  const next = await setOf(s.next.ecdsa, s.next.pq);
  say("Signing the change with your current keys, and a test signature with every new key");
  const a = await adminAuth(w, s, KIND.ROTATE, configHash(next));
  const proof = await signAll(s.next.ecdsa, s.next.pq, w.rotationProofDigest(s.account!, next));
  await admin(s, w, w.proposeRotationData(next, a, proof), "Key change proposed");
  say("Key change proposed. Apply it after the one-hour wait.");
}
async function applyRotation(): Promise<void> {
  const s = saved!, w = await walletOf(s), n = s.next!;
  await admin(s, w, w.applyRotationData(await setOf(n.ecdsa, n.pq)), "New keys applied");
  Object.assign(s, { ecdsa: n.ecdsa, pq: n.pq, generation: n.generation, epoch: Number(await w.read<bigint>(rpc, s.account!, "epoch")) });
  delete s.next;
  store();
  render();
  say("The new keys are now the wallet's keys. Download a new backup file.");
}
async function cancelRotation(): Promise<void> {
  const s = saved!, w = await walletOf(s);
  await admin(s, w, w.cancelRotationData(await adminAuth(w, s, KIND.CANCEL_ROTATION, await w.read<Hex>(rpc, s.account!, "pendingConfig"))), "Key change cancelled");
  delete s.next;
  store();
  say("The key change was cancelled.");
}

function download(name: string, body: unknown): void {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(body, null, 2)], { type: "application/json" }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
async function recoveryOn(): Promise<void> {
  const s = saved!, w = await walletOf(s), secret = newSecret(), schemes = s.pq.map((k) => k.scheme);
  const keys = await generation({ secret: bytesToHex(secret), index: 0 }, schemes, 0), rec = await setOf(keys.ecdsa, keys.pq);
  const kit: RecoveryKit = { recoveryKit: 1, chainId, account: s.account!, words: toWords(secret), schemes, verifiers: keys.pq.map((k) => k.verifier) };
  download(`xdc-quantum-wallet-${chainId}-recovery.json`, kit); // before anything is sent: these keys are not stored here
  say("Signing with your keys and with the new recovery keys");
  const a = await adminAuth(w, s, KIND.SET_RECOVERY, Wallet.recoveryPayload(rec, MIN_RECOVERY_DELAY));
  const proof = await signAll(keys.ecdsa, keys.pq, w.recoveryProofDigest(s.account!, rec, MIN_RECOVERY_DELAY));
  await admin(s, w, w.setRecoveryData(rec, MIN_RECOVERY_DELAY, a, proof), "Recovery turned on");
  say(`Recovery is on. Keep the downloaded recovery file away from this browser. Its words: ${kit.words}`);
}
async function recoveryStop(): Promise<void> {
  const s = saved!, w = await walletOf(s);
  await admin(s, w, w.cancelRecoveryData(await adminAuth(w, s, KIND.CANCEL_RECOVERY, await w.read<Hex>(rpc, s.account!, "pendingRecovery"))), "Recovery stopped");
  say("The recovery was stopped. Whoever started it holds your recovery keys: replace them now.", true);
}
/** Starts a recovery from a recovery file: new keys from new backup words take over after the wait. */
async function recoveryStart(kit: RecoveryKit): Promise<void> {
  if (kit.chainId !== chainId) throw new Error(`That recovery file is for chain ${kit.chainId}. This page is on ${chainId}.`);
  const art = arts.v3, probe = new Wallet("v3", art, chainId, kit.account, []);
  const [configId, seq] = await Promise.all([probe.read<Hex>(rpc, kit.account, "configId"), probe.read<bigint>(rpc, kit.account, "recoverySequence")]);
  const rs = fromWords(kit.words), rk = await generation({ secret: bytesToHex(rs), index: 0 }, kit.schemes, 0);
  const rec = await setOf(rk.ecdsa, rk.pq);
  const secret = newSecret(), sx = bytesToHex(secret), keys = await generation({ secret: sx, index: 0 }, kit.schemes, 0);
  const s: Saved = { chainId, kind: "v3", ...keys, fees: await feesKey(secret, 0), secret: sx, index: 0, generation: 0, account: kit.account, deployed: true,
    next: { ...keys, generation: 0, recovery: true }, ...(chain.genesis ? { genesis: chain.genesis } : {}) };
  saved = s;
  store();
  const w = new Wallet("v3", art, chainId, rec.owner, rec.keys, NO_ENTRY_POINT, 0n, configId), next = await setOf(keys.ecdsa, keys.pq);
  const deadline = now() + 900n;
  say("Signing with the recovery keys and with your new keys");
  const approval = await signAll(rk.ecdsa, rk.pq, w.authDigest(kit.account, KIND.RECOVER, 0n, seq, deadline, configHash(next)));
  const proof = await signAll(keys.ecdsa, keys.pq, w.rotationProofDigest(kit.account, next));
  await admin(s, w, w.proposeRecoveryData(rec, next, deadline, approval, proof), "Recovery started");
  render();
  say(`Recovery started. It can be finished after 7 days if the wallet's current keys do not stop it. Your NEW backup words: ${toWords(secret)}`);
}
async function recoveryFinish(): Promise<void> {
  const s = saved!, w = await walletOf(s, ZERO);
  await admin(s, w, w.applyRecoveryData(await setOf(s.ecdsa, s.pq)), "Recovery finished");
  s.epoch = Number(await w.read<bigint>(rpc, s.account!, "epoch"));
  delete s.next;
  store();
  render();
  say("The recovery is finished: your new keys control the wallet. Download a new backup file.");
}

/** Restores from the 24 words: the first wallet (index 0) of the chosen signatures, as created or after key changes. */
async function restoreWords(words: string): Promise<void> {
  if (!counterfactual()) throw new Error("This chain has no wallet address that comes from backup words. Restore from the backup file.");
  const secret = fromWords(words), s = await plan(secret, chosen()), code = await rpc.call<Hex>("eth_getCode", [s.account!, "latest"]);
  if (code !== "0x") {
    s.deployed = true;
    const w = await walletOf(s), epoch = Number(await w.read<bigint>(rpc, s.account!, "epoch")), owner = await w.read<Address>(rpc, s.account!, "owner");
    const onChain = await w.read<readonly { verifier: Address; keyHash: Hex }[]>(rpc, s.account!, "signers");
    const byVerifier = new Map(Object.entries(chain.verifiers).map(([n, v]) => [v.toLowerCase(), n as SchemeName]));
    const schemes = onChain.map((x) => byVerifier.get(x.verifier.toLowerCase()));
    let found = false;
    for (let g = 0; g <= epoch && !found && schemes.every(Boolean); g++) { // each applied key change made one generation
      const k = await generation(s, schemes as SchemeName[], g);
      if (privateKeyToAccount(k.ecdsa).address !== owner) continue;
      const pks = await keysOf(k.pq);
      if (!pks.every((p, i) => keccak256(p.publicKey) === onChain[i]!.keyHash)) continue;
      Object.assign(s, k, { generation: g, epoch });
      found = true;
    }
    if (!found) throw new Error("This wallet's keys were changed by a recovery, so the words alone cannot find them. Restore from the backup file.");
  }
  saved = s;
  store();
  render();
  say(s.deployed ? "Wallet restored from your words." : "Wallet address restored. It is created on your first payment.");
}

// ------------------------------------------------------------- live blocks
interface RawBlock { number: Hex; hash: Hex; miner: Address; gasUsed: Hex; timestamp: Hex; extraData: Hex; transactions: unknown[] }
let seen = 0, total = 0;
const times = new Map<number, number>(); // block number to its time, the last 23
const certs = new Map<number, Cert>(); // certificates by the block they are for, which may arrive later than they do
const tag = (n: number): Hex => `0x${n.toString(16)}`;
/** What a validator's vote is made of, by its size in bytes. */
const VOTES: Record<number, string> = {
  65: "ECDSA only", 731: "ECDSA and Falcon-512", 1345: "ECDSA and Falcon-1024", 1959: "ECDSA and leanXMSS", 3309: "ECDSA and ML-DSA-65",
  3374: "ECDSA and ML-DSA-65", 4692: "ECDSA and ML-DSA-87", 7953: "ECDSA and SLH-DSA-128s",
};

/** Block n, and the certificate inside it: the validators' vote on an earlier block, normally n - 1. */
async function fetchBlock(n: number): Promise<{ info: BlockInfo; of?: number; cert?: Cert }> {
  const b = await rpc.call<RawBlock>("eth_getBlockByNumber", [tag(n), false]);
  const info = { number: n, hash: b.hash, miner: b.miner, txs: b.transactions.length, gasUsed: Number(b.gasUsed), time: Number(b.timestamp) };
  try {
    // extraData = 0x02 || rlp([round, [[hash, round, number], [votes], gap], ...])
    if (sliceHex(b.extraData, 0, 1) !== "0x02") return { info };
    const [, qc] = fromRlp(sliceHex(b.extraData, 1), "hex") as unknown as [Hex, [[Hex, Hex, Hex], Hex[], Hex]];
    const votes = qc[1];
    return { info, of: Number(qc[0][2]), cert: { signed: votes.length, total, type: VOTES[size(votes[0]!)] ?? "", bytes: size(b.extraData) } };
  } catch { return { info }; } // an older or unknown header format: show the block without votes
}
function place(g: { info: BlockInfo; of?: number; cert?: Cert }): void {
  scene.add(g.info);
  const own = certs.get(g.info.number);
  if (own) scene.certify(g.info.number, own);
  if (g.cert && g.of) { certs.set(g.of, g.cert); scene.certify(g.of, g.cert); }
  times.set(g.info.number, g.info.time);
  const keep = [...times.keys()].sort((a, b) => a - b).slice(-23), first = keep[0]!, end = keep.at(-1)!;
  for (const n of times.keys()) if (n < first) times.delete(n);
  for (const n of certs.keys()) if (n < end - 40) certs.delete(n); // not `first`: older blocks may still be on their way
  $("pace").textContent = end > first ? `Latest block. A new one every ${((times.get(end)! - times.get(first)!) / (end - first)).toFixed(1)} s` : "Latest block";
}
async function follow(): Promise<void> {
  try {
    const tip = Number(await rpc.call<Hex>("eth_blockNumber"));
    if (tip > seen) {
      // At first only the newest block: one lost request for an older one must not hold up the page.
      const start = seen === 0, from = start ? tip : Math.max(seen + 1, tip - 22);
      const got = await Promise.all(Array.from({ length: tip - from + 1 }, (_, i) => fetchBlock(from + i)));
      got.forEach(place);
      seen = tip;
      $("height").textContent = num(tip);
      if (start) for (let n = tip - 1; n > Math.max(0, tip - 23); n--) void fetchBlock(n).then(place, () => undefined);
      const type = got.findLast((g) => g.cert?.type)?.cert?.type;
      $("net").textContent = type ? `Live. Validators vote with ${type}.` : "Live";
      void refresh().catch(() => undefined);
    } else if (Date.now() / 1000 - (times.get(seen) ?? 0) > 20) $("pace").textContent = "Latest block. The chain has paused.";
  } catch { $("net").textContent = "Lost the connection to the chain. Retrying."; }
  setTimeout(() => void follow(), document.hidden ? 4000 : 700);
}
async function showBlock(n: number): Promise<void> {
  const known = scene.info(n);
  const b = known?.[0] ?? (await fetchBlock(n)).info;
  let c = known?.[1];
  if (!c && n < seen) {
    const next = await fetchBlock(n + 1);
    if (next.of === n) c = next.cert;
  }
  $("cardt").textContent = `Block ${num(n)}`;
  const list: [string, string][] = [
    ["Time", new Date(b.time * 1000).toLocaleTimeString()], ["Made by", short(b.miner)], ["Hash", short(b.hash)],
    ["Transactions", String(b.txs)], ["Gas used", num(b.gasUsed)],
    ["Certificate", c ? `${c.signed}${c.total ? ` of ${c.total}` : ""} validators signed${c.type ? ` with ${c.type}` : ""}. It takes ${num(c.bytes)} bytes in the next block.` : "Not in yet. The next block carries it."],
  ];
  $("cardb").replaceChildren(...list.flatMap(([k, v]) => {
    const dt = document.createElement("dt"), dd = document.createElement("dd");
    dt.textContent = k;
    dd.textContent = v;
    return [dt, dd];
  }));
  $("card").hidden = false;
}

// ------------------------------------------------------------------ wiring
scene.onSelect = (b) => void showBlock(b.number).catch((e) => say(message(e), true));
$("make").onclick = () => void guarded(() => create());
$("early").onclick = () => void guarded(() => create(true));
$("byWords").onclick = () => { $("words").hidden = !$("words").hidden; };
$("words").onsubmit = (e) => {
  e.preventDefault();
  void guarded(() => restoreWords($<HTMLInputElement>("phrase").value).finally(() => { $<HTMLInputElement>("phrase").value = ""; }));
};
$("showWords").onclick = () => say(`Write these down, in order, and keep them offline: ${toWords(hexToBytes(saved!.secret!))}`);
$("propose").onclick = () => void guarded(proposeRotation);
$("applyRot").onclick = () => void guarded(applyRotation);
$("cancelRot").onclick = () => void guarded(cancelRotation);
$("recOn").onclick = () => void guarded(recoveryOn);
$("recStop").onclick = () => void guarded(recoveryStop);
$("recFinish").onclick = () => void guarded(recoveryFinish);
$("restore").onclick = () => $("file").click();
$("shut").onclick = () => { $("card").hidden = true; };
for (const r of document.querySelectorAll<HTMLInputElement>("[name=set]")) {
  r.onchange = () => {
    // A wallet with an address may already hold money: its keys are never thrown away here.
    if (saved?.account) { say("This wallet's keys are made. To use other signatures, change keys after it is created.", true); render(); return; }
    saved = undefined;
    render();
  };
}
$("top").onclick = () => void guarded(async () => {
  say("Asking the faucet");
  const r = await faucet(saved!.account!, "wallet");
  log({ text: "Received 25 XDC", ok: true, note: "From the test faucet", block: r.block });
  say("25 test XDC added.");
});
$("addr").onclick = async () => { // the clipboard is missing on plain http, so fall back to showing it
  try { await navigator.clipboard.writeText(saved!.account!); say("Address copied."); } catch { say(saved!.account!); }
};
$("chain").onchange = () => { location.hash = $<HTMLSelectElement>("chain").value; };
addEventListener("hashchange", () => location.reload());
$("send").onsubmit = (e) => {
  e.preventDefault();
  void guarded(async () => {
    const to = $<HTMLInputElement>("to").value.trim().replace(/^xdc/i, "0x"), text = $<HTMLInputElement>("amount").value.trim();
    if (!isAddress(to)) throw new Error("Enter a full address that starts with 0x or xdc. If you typed it by hand, check it for a mistake.");
    if (!/^\d+(\.\d{1,18})?$/.test(text) || parseEther(text) === 0n) throw new Error("Enter an amount above zero, such as 1.5.");
    await refresh();
    if (parseEther(text) > balance) throw new Error(`The wallet holds ${formatEther(balance)} XDC, which is less than that.`);
    await pay(getAddress(to), parseEther(text));
  });
};
$("attack").onsubmit = (e) => {
  e.preventDefault();
  void guarded(() => pay(privateKeyToAccount(generatePrivateKey()).address, parseEther("1"), Number($<HTMLSelectElement>("stolen").value)));
};
$("backup").onclick = () => {
  download(`xdc-quantum-wallet-${chainId}.json`, saved);
  say("Backup downloaded. Anyone with that file can spend from this wallet.");
};
let armed = 0;
$("forget").onclick = () => {
  if (Date.now() - armed > 6000) {
    armed = Date.now();
    say("This cannot be undone without a backup. Press the button again to remove the wallet.", true);
    return;
  }
  armed = 0;
  saved = undefined;
  store();
  rows = [];
  $("log").hidden = true;
  render();
  say("Wallet removed from this browser.");
};
$<HTMLInputElement>("file").onchange = (e) => {
  const input = e.target as HTMLInputElement, f = input.files?.[0];
  if (!f) return;
  void guarded(async () => {
    const text = await f.text().finally(() => { input.value = ""; });
    const kit = ((): RecoveryKit | null => { try { const k = JSON.parse(text) as RecoveryKit; return k?.recoveryKit === 1 && isAddress(k.account) ? k : null; } catch { return null; } })();
    if (kit) return recoveryStart(kit);
    const s = parseSaved(text);
    if (s.chainId !== chainId) throw new Error(`That backup is for chain ${s.chainId}. This page is on ${chainId}.`);
    saved = s;
    store();
    render();
    say("Wallet restored.");
  });
};

/** The signature sets a key change can move to on this chain, without deprecated schemes. */
function rotationSets(): string[] {
  const has = (n: string): boolean => !!chain.verifiers[n] && !deprecatedIn([n as SchemeName], chain.deprecated as Partial<Record<SchemeName, string>> | undefined).length;
  const sets = [["ML-DSA-65", "SLH-DSA-128s"], ["ML-DSA-87", "SLH-DSA-192s"], ["ML-DSA-65"], ["ML-DSA-87"], ["ML-DSA-44"], ["Falcon-1024"], ["Falcon-512"]];
  return sets.filter((x) => x.every(has)).map((x) => x.join(","));
}

async function start(): Promise<void> {
  await document.fonts.load('700 40px "Hanken Grotesk Variable"').catch(() => undefined);
  const all = (await (await fetch("/api/config")).json()) as ChainState[];
  const wanted = location.hash.slice(1);
  chain = all.find((c) => c.chainId === Number(wanted)) ?? all.find((c) => c.chainId === 20220) ?? all[0]!;
  chainId = chain.chainId;
  rpc = new Rpc(`/rpc/${chainId}`);
  const offline = (c: ChainState): boolean => c.reason.includes("no public RPC");
  $("chain").replaceChildren(...all.map((c) => {
    const o = new Option(`Chain ${c.chainId}${c.kind ? "" : offline(c) ? ", offline" : ", view only"}`, String(c.chainId), false, c === chain);
    o.disabled = offline(c);
    return o;
  }));
  try {
    const t = localStorage.getItem(slot());
    if (t) saved = parseSaved(t);
  } catch { say("The saved wallet could not be read. Restore it from a backup file.", true); }
  if (chain.kind && !chain.verifiers["ML-DSA-65"]) { // no native check here: offer the signatures a contract can check
    const sets: [string, SchemeName, string][] = [["Strongest", "Falcon-1024", "The larger key, with about twice the network fee."], ["Cheapest", "Falcon-512", "The smaller key and the lower network fee."]];
    const usable = sets.filter(([, s]) => chain.verifiers[s]);
    document.querySelectorAll<HTMLLabelElement>(".pick").forEach((el, i) => {
      el.hidden = i >= usable.length;
      if (el.hidden) return;
      const [name, scheme, note] = usable[i]!, b = document.createElement("b");
      el.querySelector("input")!.value = scheme;
      b.textContent = usable.length > 1 ? name : "Falcon";
      el.querySelector("span")!.replaceChildren(b, `ECDSA and ${scheme}.${usable.length > 1 ? ` ${note}` : ""}`);
    });
  }
  render();
  if (offline(chain)) { say(chain.reason, true); return; }
  if (wanted && Number(wanted) !== chainId) say(`This app does not know chain ${wanted.slice(0, 20)}. It shows chain ${chainId} instead.`, true);
  // Not every chain offers this method, and some take a minute to say so. The page does not wait for it:
  // without it, it shows how many signed, not out of how many.
  void rpc.call<{ masternodes?: unknown[] } | null>("XDPoS_getV2BlockByNumber", ["latest"]).then((v) => { total = v?.masternodes?.length ?? 0; }, () => undefined);
  void follow();
  const options = rotationSets();
  $<HTMLSelectElement>("rotset").replaceChildren(...options.map((o) => new Option(`ECDSA and ${o.replace(",", " and ")}`, o)));
  if (saved?.genesis && chain.genesis && saved.genesis !== chain.genesis) {
    say(`This chain was reset since this wallet was made (its first block changed from ${short(saved.genesis)} to ${short(chain.genesis)}). The wallet and its test XDC are not on the new chain. Remove it and create a new one.`, true);
  } else if (saved?.account && saved.deployed !== false && (await rpc.call<Hex>("eth_getCode", [saved.account, "latest"])) === "0x") {
    say("Your saved wallet is not on this chain. The test chain was probably reset.", true);
  } else if (saved?.account) {
    const old = deprecatedIn(saved.pq.map((k) => k.scheme), chain.deprecated as Partial<Record<SchemeName, string>> | undefined);
    if (old.length) {
      say(`${old.map((o) => `${o.scheme} is no longer advised (${o.note})`).join(". ")}. Change your keys: open Change keys.`, true);
      if (saved.kind === "v3") ($("change") as HTMLDetailsElement).open = true;
    }
  }
  await refresh();
}
start().catch((e) => say(message(e), true));
