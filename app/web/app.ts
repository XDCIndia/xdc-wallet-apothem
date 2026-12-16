// Page controller: keys, payments, the attack test, and feeding live blocks to the scene.
import { bytesToHex, formatEther, fromRlp, getAddress, hexToBytes, isAddress, parseEther, size, sliceHex, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { Rpc } from "../src/rpc.ts";
import { SCHEMES, type SchemeName } from "../src/schemes.ts";
import type { ChainState } from "../src/chains.ts";
import { Wallet, ecdsa, payGas, type Artifact, type Key, type Kind, type Sigs } from "../src/wallet.ts";
import { ChainScene, type BlockInfo, type Cert } from "./scene.ts";
import type { Done, Job } from "./signer.worker.ts";
import artifacts from "virtual:wallet";

interface Saved { chainId: number; kind: Kind; ecdsa: Hex; fees: Hex; pq: { scheme: SchemeName; seed: Hex; verifier: Address }[]; account?: Address }
interface Row { text: string; ok: boolean; note: string; block?: number }

const $ = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T;
const arts = artifacts as unknown as Record<Kind, Artifact>;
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
  const ok = s && typeof s.chainId === "number" && (s.kind === "v3" || s.kind === "compact") && hex(s.ecdsa, 32) && hex(s.fees, 32) && Array.isArray(s.pq) && s.pq.length > 0
    && s.pq.every((k) => Object.hasOwn(SCHEMES, k.scheme) && hex(k.seed, SCHEMES[k.scheme].seedBytes) && isAddress(k.verifier))
    && (s.account === undefined || isAddress(s.account));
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
    await refresh().catch(() => undefined);
  }
}
function render(): void {
  $("create").hidden = !!saved?.account || !chain.kind;
  $("watch").hidden = !!chain.kind;
  $("why").textContent = chain.reason;
  $("wallet").hidden = !saved?.account;
  $("keys").hidden = !saved?.account;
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
async function walletOf(s: Saved): Promise<Wallet> {
  const keys: Key[] = [];
  for (const k of s.pq) keys.push({ scheme: k.scheme, verifier: k.verifier, publicKey: (await ask(k.scheme, k.seed)).publicKey! });
  return new Wallet(s.kind, arts[s.kind], s.chainId, privateKeyToAccount(s.ecdsa).address, keys);
}
/** Tops up the fee account when it could not pay for `gas`. */
async function ensureFees(s: Saved, gas: bigint): Promise<void> {
  const a = privateKeyToAccount(s.fees).address;
  if ((await rpc.balance(a)) >= (BigInt(await rpc.call<Hex>("eth_gasPrice")) * gas * 12n) / 10n) return;
  say("Getting test XDC for network fees");
  await faucet(a, "fees");
}
const gasFor = (s: Saved): bigint => payGas(s.kind, s.pq.map((k) => k.scheme));

async function create(): Promise<void> {
  say("Making your keys in this browser");
  saved ??= {
    chainId, kind: chain.kind!, ecdsa: generatePrivateKey(), fees: generatePrivateKey(),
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
$("make").onclick = () => void guarded(create);
$("restore").onclick = () => $("file").click();
$("shut").onclick = () => { $("card").hidden = true; };
for (const r of document.querySelectorAll<HTMLInputElement>("[name=set]")) r.onchange = () => { saved = undefined; render(); };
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
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(saved, null, 2)], { type: "application/json" }));
  a.download = `xdc-quantum-wallet-${chainId}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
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
    const s = parseSaved(await f.text().finally(() => { input.value = ""; }));
    if (s.chainId !== chainId) throw new Error(`That backup is for chain ${s.chainId}. This page is on ${chainId}.`);
    saved = s;
    store();
    render();
    say("Wallet restored.");
  });
};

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
  if (saved?.account && (await rpc.call<Hex>("eth_getCode", [saved.account, "latest"])) === "0x") say("Your saved wallet is not on this chain. The test chain was probably restarted.", true);
  await refresh();
}
start().catch((e) => say(message(e), true));
