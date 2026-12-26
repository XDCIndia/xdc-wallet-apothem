// Page controller: keys, payments, the attack test, key changes and recovery, and feeding live blocks to the scene.
import { bytesToHex, formatEther, fromRlp, getAddress, hexToBytes, isAddress, keccak256, parseEther, size, sliceHex, toEventSelector, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { Rpc } from "../src/rpc.ts";
import { SCHEMES, deprecatedIn, type SchemeName } from "../src/schemes.ts";
import { HOME_CHAIN, type ChainState } from "../src/chains.ts";
import { DEFAULT_CHANNEL, KIND, MIN_RECOVERY_DELAY, UNLIMITED, NO_ENTRY_POINT, Wallet, configHash, createGas, ecdsa, payGas, type Artifact, type Key, type KeySet, type Kind, type Sigs } from "../src/wallet.ts";
import { ecdsaKey, feesKey, fromWords, newSecret, schemeSeed, toWords } from "../src/backup.ts";
import { xdcForm } from "../src/address.ts";
import { ChainScene, type BlockInfo, type Cert } from "./scene.ts";
import type { Done, Job } from "./signer.worker.ts";
import artifacts from "virtual:wallet";
import qrcode from "qrcode-generator";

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
  /** v4: payments on hold, until they are released or undone. Amounts are decimal wei. */
  held?: { id: string; to: Address; value: string; releaseAt: number }[];
  /** v4: a looser daily limit that waits to be applied, in decimal wei ("0" removes the limit). */
  nextCap?: string;
  /** v4: a freeze set-up that waits to be applied. */
  nextFreeze?: { verifier: Address; keyHash: Hex; escape: Hex };
  /** The epoch in which this browser last set the recovery keys. V3 keeps old recovery keys after a key change. */
  recEpoch?: number;
}
/** v4: a proposal can be applied for 14 days once it is ready. */
const LIFETIME = 14n * 86_400n;
/** What "Set up emergency freeze" downloads: one file that can only freeze, one that only works on a frozen wallet. */
interface FreezeFile { freezeFile: 1; chainId: number; account: Address; scheme: SchemeName; seed: Hex }
interface EscapeFile { escapeFile: 1; chainId: number; account: Address; words: string; schemes: SchemeName[] }
/** What "Turn on recovery" downloads. Keep it apart from the wallet backup. */
interface RecoveryKit { recoveryKit: 1; chainId: number; account: Address; words: string; schemes: SchemeName[]; verifiers: Address[]; kind?: "v3" | "v4" }
interface Row {
  text: string; ok: boolean; note: string; block?: number;
  /** Since the panel redesign: when it happened, what it was, and for payments the amount and the other side. */
  at?: number; kind?: "out" | "in" | "attack"; amount?: string; to?: Address;
}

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
let chains: ChainState[] = [];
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
  const ok = s && typeof s.chainId === "number" && (s.kind === "v4" || s.kind === "v3" || s.kind === "compact") && hex(s.ecdsa, 32) && hex(s.fees, 32) && keys(s.pq)
    && (s.account === undefined || isAddress(s.account)) && (s.secret === undefined || hex(s.secret, 32)) && (s.genesis === undefined || hex(s.genesis, 32))
    && (s.next === undefined || (hex(s.next.ecdsa, 32) && keys(s.next.pq)));
  if (!ok) throw new Error(notOurs);
  return s;
}

// ---------------------------------------------------------------------- ui
const scene = new ChainScene($("gl"), $("gates"));
let fade: ReturnType<typeof setTimeout> | undefined;
function say(text: string, bad = false): void {
  $("status").textContent = text;
  $("toast").hidden = !text;
  if (chain) $("foot").hidden = !!text || !!panel; // they share the bottom of the column
  clearTimeout(fade);
  if (text && !bad && !busy && text.length < 90) fade = setTimeout(() => say(""), 8000);
  $("toast").classList.toggle("bad", bad);
}
function log(r: Row): void {
  rows = [{ at: Date.now(), ...r }, ...rows].slice(0, 20);
  try { localStorage.setItem(`${slot()}-log`, JSON.stringify(rows)); } catch { /* the list is only a convenience */ }
  renderLog();
}
/** An icon from the sprite in index.html. */
function icon(name: string): SVGSVGElement {
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), use = document.createElementNS(ns, "use");
  use.setAttribute("href", `#i-${name}`);
  svg.append(use);
  return svg;
}
function el<K extends keyof HTMLElementTagNameMap>(name: K, className = "", ...inside: (Node | string)[]): HTMLElementTagNameMap[K] {
  const e = document.createElement(name);
  if (className) e.className = className;
  e.append(...inside);
  return e;
}
/** A list row: icon, title with a line below it, and something at the end. */
function row(name: string, look: string, title: string, sub: string, end?: Node): HTMLButtonElement {
  const b = el("button", "row", el("span", `disc ${look}`, icon(name)), el("span", "", el("b", "", title), el("small", "", sub)), ...(end ? [end] : []));
  b.type = "button";
  b.dataset.nav = "";
  return b;
}
const pairs = (list: [string, string][]): HTMLElement[] => list.flatMap(([k, v]) => [el("dt", "", k), el("dd", "", v)]);

let allRows = false;
function renderLog(): void {
  $("nothing").hidden = rows.length > 0 || !!saved?.held?.length;
  $("more").hidden = rows.length <= 6;
  $("more").textContent = allRows ? "Show less" : `Show all ${rows.length}`;
  let day = "";
  $("rows").replaceChildren(...(allRows ? rows : rows.slice(0, 6)).flatMap((x) => {
    const out: HTMLElement[] = [], d = x.at ? new Date(x.at).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" }) : "Earlier";
    if (d !== day) out.push(el("li", "day", day = d));
    const attack = x.kind === "attack" || /^(Theft|Attack)/.test(x.text), paid = x.kind === "out" || /^Sent/.test(x.text), got = x.kind === "in" || /^Received/.test(x.text);
    const b = row(attack ? "attack" : !x.ok ? "close" : paid ? "send" : got ? "receive" : "shield", attack || !x.ok ? "pink" : "",
      x.amount && paid ? "Sent" : x.amount && got ? "Received" : x.text, x.to && paid ? `To ${short(x.to)}` : x.block ? `Block ${num(x.block)}` : x.note,
      x.amount ? el("span", "end", el("b", "", x.amount)) : undefined);
    b.onclick = () => showRow(x);
    out.push(el("li", "", b));
    return out;
  }));
}
function showRow(x: Row): void {
  const list: [string, string][] = [["Status", x.ok ? "Confirmed" : "Refused"]];
  if (x.to) list.push(["To", x.to]);
  if (x.at) list.push(["Time", new Date(x.at).toLocaleString()]);
  if (x.block) list.push(["Block", num(x.block)]);
  list.push(["Details", x.note]);
  const inside: Node[] = [el("dl", "", ...pairs(list))];
  if (x.block) {
    const b = el("button", "main", "Show the block"), at = x.block;
    b.style.marginTop = "20px";
    b.onclick = () => { sheet().close(); void showBlock(at).catch((e) => say(message(e), true)); };
    inside.push(b);
  }
  openSheet(x.text, ...inside);
}

// ------------------------------------------------------------------ panels
const sheet = (): HTMLDialogElement => $<HTMLDialogElement>("sheet");
function openSheet(title: string, ...inside: Node[]): void {
  $("sheetT").textContent = title;
  $("sheetB").replaceChildren(...inside);
  if (!sheet().open) sheet().showModal();
}
/** Panels opened from another one: their title and where the back arrow leads. */
const PANELS = {
  import: ["Restore a wallet", ""], send: ["Send", ""], confirm: ["Review", "send"], receive: ["Receive", ""], limit: ["Daily limit", ""], freeze: ["Emergency freeze", ""],
  recovery: ["Recovery", ""], change: ["Change keys", ""], backup: ["Backup", ""], words: ["Backup words", "backup"], test: ["Security test", ""],
} as const;
type Panel = keyof typeof PANELS;
let panel: Panel | "" = "";
/** Keeps the create panel in place until a wallet being made is finished. */
let creating = false;
const root = (): string => (!chain.kind ? "watch" : saved?.account && !creating ? "home" : "create");
function show(): void {
  const at = panel || root(), home = at === "home";
  for (const v of document.querySelectorAll<HTMLElement>("#body>section")) v.hidden = v.id !== `v-${at}`;
  $("back").hidden = !panel;
  $("chain").hidden = !!panel;
  $("addr").hidden = $("menu").hidden = !home;
  $("title").hidden = home;
  $("title").textContent = panel ? PANELS[panel][0] : "XDC Wallet";
  $("foot").hidden = !!panel || !$("toast").hidden;
}
/** Opens a panel, or with "" the page's main one. */
function go(to: Panel | ""): void {
  panel = to;
  if (!busy && !$("toast").classList.contains("bad")) say("");
  if (to !== "words") hideWords();
  if (to === "words") {
    $("wordList").replaceChildren(...Array.from({ length: 24 }, () => el("li", "", "hidden")));
    $("reveal").hidden = false;
    $<HTMLButtonElement>("wordsDone").disabled = true;
  }
  show();
  $("body").scrollTop = 0;
  if (matchMedia("(max-width:820px)").matches) scrollTo(0, 0); // the wallet starts right below the pinned 3D view
  $("title").focus({ preventScroll: true });
}
function hideWords(): void { $("wordList").replaceChildren(); }
const TABS = ["Tokens", "Activity", "Security"] as const;
function tab(name: (typeof TABS)[number]): void {
  for (const t of TABS) {
    $(`tab${t}`).setAttribute("aria-selected", String(t === name));
    $(`tab${t}`).tabIndex = t === name ? 0 : -1;
    $(`p-${t.toLowerCase()}`).hidden = t !== name;
  }
}
/** Whether this browser's owner has saved the words or a backup file. */
const isSafe = (): boolean => { try { return localStorage.getItem(`${slot()}-safe`) === saved?.account; } catch { return false; } };
function markSafe(): void {
  try { localStorage.setItem(`${slot()}-safe`, saved!.account!); } catch { /* the reminder stays */ }
  render();
}
/** Rings like the ones a payment crosses in the 3D view, turned by the address, so each wallet has its own face. */
function face(a: Address): string {
  const b = hexToBytes(a), tones = ["#8fd3ff", "#ffffff", "#4f9fd8", "#bfe6d8", "#d9ccff"];
  const ring = (r: number, i: number): string => {
    const c = 2 * Math.PI * r, on = c * (0.35 + (b[i]! / 255) * 0.5);
    return `<circle cx="17" cy="17" r="${r}" fill="none" stroke="${tones[b[i + 3]! % tones.length]}" stroke-width="3.4" stroke-dasharray="${on.toFixed(1)} ${(c - on).toFixed(1)}" transform="rotate(${Math.round((b[i + 6]! / 255) * 360)} 17 17)"/>`;
  };
  return `<svg viewBox="0 0 34 34" aria-hidden="true"><circle cx="17" cy="17" r="17" fill="#1b3d5e" stroke="none"/>${ring(12, 0)}${ring(7, 1)}<circle cx="17" cy="17" r="2.600" fill="${tones[b[9]! % tones.length]}" stroke="none"/></svg>`;
}
function qrSvg(text: string): string {
  const q = qrcode(0, "M");
  q.addData(text);
  q.make();
  const n = q.getModuleCount();
  let d = "";
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (q.isDark(y, x)) d += `M${x} ${y}h1v1h-1z`;
  return `<svg viewBox="0 0 ${n} ${n}" shape-rendering="crispEdges" aria-hidden="true"><path d="${d}"/></svg>`;
}

function setBusy(on: boolean): void {
  busy = on;
  $("toast").classList.toggle("busy", on);
  if (!on && !$("toast").classList.contains("bad")) say($("status").textContent); // starts its timer
  for (const b of document.querySelectorAll<HTMLButtonElement | HTMLInputElement>("aside button:not([data-nav]):not([role=tab]), [name=set]")) b.disabled = on;
}
async function guarded(work: () => Promise<void>): Promise<void> {
  if (busy) return;
  say("");
  setBusy(true);
  try { await work(); } catch (e) { say(message(e), true); } finally {
    setBusy(false);
    adminAt = 0;
    await refresh().catch(() => undefined);
  }
}
function render(): void {
  $("why").textContent = chain.reason;
  const admin = !!saved?.account && saved.kind !== "compact" && saved.deployed !== false;
  $("change").hidden = !admin;
  $("recovery").hidden = !admin;
  const v4 = admin && saved?.kind === "v4";
  for (const id of ["limit", "freeze", "holdBox"]) $(id).hidden = !v4;
  renderHeld();
  if (panel && panel !== "import" && !saved?.account) panel = "";
  show();
  $("early").hidden = !counterfactual() || !!saved;
  $("showWords").hidden = !saved?.secret;
  $("phraseNote").hidden = !saved?.secret;
  $("phraseNote").textContent = "Your 24 backup words bring back every key and this wallet's address. After a key change done by recovery, keep the backup file as well: the old words no longer find the wallet.";
  $("unborn").hidden = saved?.deployed !== false;
  const safe = isSafe();
  $("unsafe").hidden = safe || saved?.deployed === false;
  state("stBackup", safe ? "Saved" : "Not saved yet", safe ? "on" : "bad");
  if (!chain.kind) { scene.setGates([]); return; }
  scene.setGates(["ECDSA", ...(saved?.pq.map((k) => k.scheme) ?? chosen())]);
  if (!saved?.account) return;
  const pq = saved.pq;
  $("addrText").textContent = `${saved.account.slice(0, 6)}…${saved.account.slice(-4)}`;
  $("full").textContent = saved.account;
  $("fullXdc").textContent = xdcForm(saved.account);
  $("recvChain").textContent = $("onChain").textContent = `Chain ${chainId}`;
  if ($("face").dataset.of !== saved.account) {
    $("face").dataset.of = saved.account;
    $("face").innerHTML = face(saved.account);
    $("qr").innerHTML = qrSvg(saved.account);
  }
  $<HTMLSelectElement>("stolen").replaceChildren(...pq.map((_, i) => new Option(["ECDSA", ...pq.slice(0, i).map((k) => k.scheme)].join(" and "), String(i))));
}
async function refresh(): Promise<void> {
  if (!saved?.account) return;
  const s = saved, [mine, fees] = await Promise.all([rpc.balance(s.account!), rpc.balance(privateKeyToAccount(s.fees).address).catch(() => undefined)]);
  if (saved !== s) return;
  balance = mine;
  const [whole, part = ""] = formatEther(balance).split(".");
  const text = `${num(BigInt(whole!))}${part ? "." + part.slice(0, 4) : ""}`;
  $("balance").textContent = `${text} XDC`;
  $("tokenXdc").textContent = text;
  $("have").textContent = `${text} XDC available`;
  if (fees !== undefined) $("tokenFee").textContent = xdc(fees).replace(" XDC", "");
  await refreshAdmin();
}
const ZERO: Hex = `0x${"00".repeat(32)}`;
/** The short state at the right of a Protection row. */
function state(id: string, text: string, look: "" | "on" | "bad" = ""): void { $(id).textContent = text; $(id).className = look; }
/** Pending key change and recovery, read from the wallet. */
let adminAt = 0;
async function refreshAdmin(force = false): Promise<void> {
  const s = saved;
  if (!s?.account || s.kind === "compact" || s.deployed === false) return;
  if (!force && Date.now() - adminAt < 15_000) return; // a few calls, not on every block
  adminAt = Date.now();
  const w = await walletOf(s), a = s.account;
  const [pc, pr, rc] = await Promise.all([w.read<Hex>(rpc, a, "pendingConfig"), w.read<Hex>(rpc, a, "pendingRecovery"), w.read<Hex>(rpc, a, "recoveryConfig")]);
  const rot = pc !== ZERO, rec = pr !== ZERO, t = now();
  const rotAt = rot ? await w.read<bigint>(rpc, a, "pendingReadyAt") : 0n, recAt = rec ? await w.read<bigint>(rpc, a, "recoveryReadyAt") : 0n;
  const mine = !!s.next && !s.next.recovery && pc === configHash(await setOf(s.next.ecdsa, s.next.pq));
  $("applyRot").hidden = !rot || !mine;
  const rotLate = rot && s.kind === "v4" && t > rotAt + LIFETIME;
  (($("applyRot") as HTMLButtonElement).disabled) = busy || t < rotAt || rotLate;
  $("cancelRot").hidden = !rot || !!s.next?.recovery;
  $("propose").hidden = $("rotBox").hidden = rot;
  $("changeNote").textContent = rotLate ? "A key change was not applied in time and has expired. Cancel it, then start again if you still want it." : rot
    ? `A key change is waiting. It can be applied from ${when(rotAt)}.${mine ? "" : " These are not keys this browser proposed: cancel it unless you made it elsewhere."}`
    : "Replace every key of this wallet. The change waits one hour, and until then your current keys can cancel it. Payments signed before the change stop working after it."
      + (s.kind === "v4" ? " Recovery and the escape file are switched off by a key change: set them up again afterwards." : "");
  const ours = !!s.next?.recovery;
  state("stChange", rot ? "Waiting" : s.pq.map((k) => k.scheme).join(", "), rot ? "on" : "");
  // A V3 contract keeps its recovery keys when the signing keys change. Say so until they are replaced from here.
  const oldRec = s.kind === "v3" && rc !== ZERO && (s.epoch ?? 0) > (s.recEpoch ?? 0);
  state("stRecovery", rec ? (ours ? "Waiting" : "Started by someone") : rc === ZERO ? "Off" : oldRec ? "Check" : "On", (rec && !ours) || oldRec ? "bad" : rec || rc !== ZERO ? "on" : "");
  $("recOn").hidden = rec || ours;
  $("recOn").textContent = rc === ZERO ? "Turn on recovery" : "Replace the recovery keys";
  $("recStop").hidden = !rec || ours;
  $("recFinish").hidden = !rec || !ours;
  (($("recFinish") as HTMLButtonElement).disabled) = busy || t < recAt;
  $("recNote").textContent = rec
    ? ours ? `Your recovery is waiting. It can be finished from ${when(recAt)}, unless the wallet's current keys stop it.`
      : `Someone started a recovery of this wallet. It takes over from ${when(recAt)}. If that was not you, stop it now, then replace the recovery keys.`
    : rc === ZERO ? "Off. Without recovery, losing one key locks the wallet. With it, a second set of keys can take over after 7 days, and your current keys can stop that."
      : oldRec ? "This wallet's signing keys were changed, but recovery keys set earlier still work: whoever has them can take the wallet after 7 days. If your old keys may have been stolen, or you did not set these recovery keys, replace them now."
      : "On. Your recovery keys can take over after a 7-day wait that your current keys can stop.";
  if (s.kind === "v4") await refreshV4(s, w);
  $("alarm").hidden = !document.querySelector("#stLimit.bad,#stFreeze.bad,#stRecovery.bad,#stChange.bad");
  if (rec && !ours) say("Someone started a recovery of this wallet. Open Recovery to stop it.", true);
}

const xdc = (v: bigint): string => `${Number(formatEther(v)).toLocaleString("en-US", { maximumFractionDigits: 4 })} XDC`;
let frozen = false;
/** Daily limit, freeze and held payments, read from the wallet. */
async function refreshV4(s: Saved, w: Wallet): Promise<void> {
  const a = s.account!;
  const [cap, left, waiting, ice, freezeKey, escapeSet, iceNext] = await Promise.all([
    w.read<bigint>(rpc, a, "capOf", [DEFAULT_CHANNEL]), w.read<bigint>(rpc, a, "available", [0n]),
    w.read<readonly [Hex, bigint, bigint]>(rpc, a, "pendingCap", [DEFAULT_CHANNEL]), w.read<boolean>(rpc, a, "frozen"), w.read<Hex>(rpc, a, "freezeKeyHash"), w.read<Hex>(rpc, a, "escapeConfig"),
    w.read<readonly [Hex, bigint, bigint]>(rpc, a, "pendingFreeze"),
  ]);
  frozen = ice;
  const none = cap === 0n || cap === UNLIMITED;
  const pending = waiting[0] !== ZERO && Number(waiting[2]) === (s.epoch ?? 0), mine = pending && s.nextCap !== undefined && Wallet.capWaiting(BigInt(s.nextCap)) === waiting[0];
  $("limitNote").textContent = (none ? "No limit is set. With one, a payment above it has to be held for at least an hour, so you have time to undo it."
    : `This wallet may send ${xdc(cap)} per day. ${xdc(left)} is left now, and it refills all the time, so up to twice the limit can leave within 24 hours. Larger payments must be held for 65 minutes.`)
    + (pending ? ` A ${mine ? (s.nextCap === "0" ? "removal of the limit" : `new limit of ${xdc(BigInt(s.nextCap!))}`) : "change of the limit made elsewhere"} can be applied from ${when(waiting[1])}.` : " A lower limit works at once. A higher one, or none, waits one hour.");
  state("stLimit", none ? "Off" : `${xdc(left)} left of ${xdc(cap)}`, none ? "" : "on");
  // A freeze set-up waits one hour, because an escape set can take the wallet at once.
  const icing = iceNext[0] !== ZERO && Number(iceNext[2]) === (s.epoch ?? 0) && now() <= iceNext[1] + LIFETIME;
  const myIce = icing && !!s.nextFreeze && Wallet.freezeWaiting(s.nextFreeze) === iceNext[0];
  state("stFreeze", ice ? "Frozen" : icing ? "Waiting" : freezeKey === ZERO ? "Off" : "Ready", ice || (icing && !myIce) ? "bad" : icing || freezeKey !== ZERO ? "on" : "");
  $("limitOff").hidden = none || pending;
  $("limitApply").hidden = !mine;
  ($("limitApply") as HTMLButtonElement).disabled = busy || now() < waiting[1];
  $("freezeOn").hidden = myIce;
  $("freezeOn").textContent = freezeKey === ZERO && !icing ? "Set up emergency freeze" : "Make new freeze and escape files";
  $("freezeApply").hidden = !myIce;
  ($("freezeApply") as HTMLButtonElement).disabled = busy || now() < iceNext[1];
  const noEscape = freezeKey !== ZERO && escapeSet === ZERO;
  $("freezeNote").textContent = ice ? `This wallet is frozen: nothing can be sent. ${noEscape ? "It has no working escape file, so change keys and wait an hour. If the freeze file itself was stolen, make new files first and apply them, then change keys." : "Use the escape file to move it to its new keys at once, or change keys and wait an hour."}`
    : freezeKey === ZERO ? "Off. This makes two files. The freeze file can stop all payments with one signature and can do nothing else. The escape file then moves the frozen wallet to new keys. Keep them in two different places: whoever has both can take the wallet."
      : noEscape ? "On, but without an escape file: it was used, or the keys were changed. A frozen wallet then leaves that state only by a key change, which waits an hour. Make new files to have both again."
      : "On. If you think your keys were stolen, open your freeze file here to stop all payments.";
  if (icing) $("freezeNote").textContent += myIce ? ` New files are waiting: they start to work when you apply them, from ${when(iceNext[1])}.`
    : ` Someone proposed another freeze set-up, which can be applied from ${when(iceNext[1])}. If that was not you, your keys may be stolen: change keys now.`;
  if (ice) say("This wallet is frozen. Open Emergency freeze to continue.", true);
  // Forget held payments that someone else released, or that a key change made void.
  if (s.held?.length) {
    const state = await Promise.all(s.held.map((h) => w.read<readonly [Hex, bigint, bigint]>(rpc, a, "scheduled", [BigInt(h.id)])));
    const keep = s.held.filter((_, i) => state[i]![0] !== ZERO && Number(state[i]![2]) === (s.epoch ?? 0));
    if (keep.length !== s.held.length && saved === s) { s.held = keep; store(); }
  }
  renderHeld();
}
function renderHeld(): void {
  const list = saved?.held ?? [];
  $("held").hidden = !list.length;
  $("count").hidden = !list.length;
  $("count").textContent = String(list.length);
  $("nothing").hidden = rows.length > 0 || list.length > 0;
  $("heldRows").replaceChildren(...list.map((h) => {
    const li = document.createElement("li"), t = document.createElement("span"), undo = document.createElement("button"), go = document.createElement("button");
    const due = Number(now()) >= h.releaseAt;
    t.textContent = `${xdc(BigInt(h.value))} to ${short(h.to)}. ${due ? "Ready to send." : `Can be sent from ${when(BigInt(h.releaseAt))}.`}`;
    undo.className = go.className = "small";
    undo.textContent = "Undo";
    undo.disabled = busy;
    undo.onclick = () => void guarded(() => undoHeld(h.id));
    go.textContent = "Send it";
    go.disabled = busy || !due || frozen;
    go.onclick = () => void guarded(() => releaseHeld(h.id));
    li.append(t, undo, go);
    return li;
  }));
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

/** A full wallet with a HybridDeployer: keys from new backup words and the address they will have, before anything is sent. */
async function plan(secret: Uint8Array, schemes: SchemeName[], kind: Kind = chain.kind!): Promise<Saved> {
  const sx = bytesToHex(secret), keys = await generation({ secret: sx, index: 0 }, schemes, 0);
  const s: Saved = { chainId, kind, ...keys, fees: await feesKey(secret, 0), secret: sx, index: 0, generation: 0, epoch: 0, deployed: false, ...(chain.genesis ? { genesis: chain.genesis } : {}) };
  s.account = (await walletOf(s)).futureAddress(chain.deployer!, 0);
  return s;
}
const counterfactual = (): boolean => (chain.kind === "v3" || chain.kind === "v4") && !!chain.deployer;

/** Creates a planned wallet at its address, through the HybridDeployer. Any money sent there first is kept. */
async function deployPlanned(s: Saved): Promise<void> {
  const w = await walletOf(s);
  if (w.futureAddress(chain.deployer!, s.index ?? 0) !== s.account) throw new Error("These keys belong to another address. Nothing was sent.");
  await ensureFees(s, createGas(s.kind, s.pq.map((k) => k.scheme)));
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
    say("Your wallet is ready. Next, back it up.");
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
  await ensureFees(s, createGas(s.kind, s.pq.map((k) => k.scheme)));
  let proof: Sigs | undefined;
  if (s.kind !== "compact") {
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
    if (why?.name === "OverCap" && !attack) throw new Error(`That is more than your daily limit has left (${xdc(await w.read<bigint>(rpc, account, "available", [0n]))}). Choose "Hold 65 minutes" to send it anyway.`);
    if (why && !attack) throw new Error(`The wallet would refuse this payment (${why.name}). Nothing was sent.`);
    say("Sent. Waiting for a block");
    const r = await rpc.receipt(await rpc.send(s.fees, chainId, { to: account, data, ...(attack ? { gas: gasFor(s) } : {}) }));
    const block = Number(r.blockNumber), gas = `${num(BigInt(r.gasUsed))} gas`, amount = `${formatEther(value)} XDC`;
    if (r.status === "0x1") {
      await flight.pass(block);
      log({ text: attack ? `Attack succeeded: ${amount} taken` : `Sent ${amount} to ${short(to)}`, ok: !attack, note: `${gas}. The chain checked ${s.pq.length + 1} signatures.`, block, ...(attack ? { kind: "attack" as const } : { kind: "out" as const, amount: `-${amount}`, to }) });
      say(attack ? "The attack worked. That should never happen, so please report it." : `${amount} arrived in block ${block}.`, attack);
    } else {
      const at = why?.name === "QuantumAuthFailed" && why.signer !== undefined ? why.signer + 1 : 0;
      await flight.stop(at);
      const gate = at ? s.pq[at - 1]!.scheme : (why?.name ?? "the contract");
      log({ text: attack ? `Theft of ${amount} blocked` : "Payment refused", ok: attack, note: `Stopped at ${gate}. ${gas}, paid by the sender.`, block, ...(attack ? { kind: "attack" as const } : {}) });
      say(attack ? `Blocked at ${gate}. The chain rejected it in block ${block} and no XDC left the wallet.` : `Refused at ${gate}.`, !attack);
    }
  } catch (e) { flight.abort(); throw e; }
}

/** v4: signs the payment now, the chain keeps it until `seconds` have passed. Every key can take it back until it is sent. */
async function hold(to: Address, value: bigint, seconds: number): Promise<void> {
  const s = saved!;
  if (s.deployed === false) await deployPlanned(s);
  const w = await walletOf(s), a = s.account!, p = { to, value }, releaseAt = now() + BigInt(seconds);
  await ensureFees(s, 2n * gasFor(s));
  say("Signing with every key");
  const deadline = now() + 600n, seq = await w.sequence(rpc, a);
  const sigs = await signAll(s.ecdsa, s.pq, w.authDigest(a, KIND.SCHEDULE, 0n, seq, deadline, Wallet.schedulePayload(p, releaseAt)));
  const data = w.scheduleData(p, releaseAt, { channel: 0n, deadline, sigs });
  const why = await w.refusal(rpc, privateKeyToAccount(s.fees).address, a, data);
  if (why?.name === "OverCap") throw new Error('That is more than your daily limit has left. Choose "Hold 65 minutes" to send it anyway.');
  if (why) throw new Error(`The wallet would refuse this payment (${why.name}). Nothing was sent.`);
  const r = await rpc.receipt(await rpc.send(s.fees, chainId, { to: a, data }));
  const id = r.logs?.find((l) => l.topics[0] === toEventSelector("PaymentScheduled(uint256,uint192,uint256,uint256)"))?.topics[1];
  if (r.status !== "0x1" || !id) throw new Error("The chain refused to hold the payment.");
  s.held = [...(s.held ?? []), { id: BigInt(id).toString(), to, value: value.toString(), releaseAt: Number(releaseAt) }];
  store();
  log({ text: `${xdc(value)} to ${short(to)} on hold`, ok: true, note: `${num(BigInt(r.gasUsed))} gas`, block: Number(r.blockNumber) });
  render();
  say(`On hold. Come back after ${when(releaseAt)} and press Send it, or press Undo before that.`);
}
async function undoHeld(id: string): Promise<void> {
  const s = saved!, w = await walletOf(s), h = s.held!.find((x) => x.id === id)!;
  say("Signing the undo with every key");
  await admin(s, w, w.cancelScheduledData(BigInt(id), await adminAuth(w, s, KIND.CANCEL_SCHEDULED, `0x${BigInt(id).toString(16).padStart(64, "0")}`)), `Payment of ${xdc(BigInt(h.value))} undone`);
  s.held = s.held!.filter((x) => x.id !== id);
  store();
  say("The payment was undone. No XDC left the wallet.");
}
async function releaseHeld(id: string): Promise<void> {
  const s = saved!, w = await walletOf(s), h = s.held!.find((x) => x.id === id)!;
  const flight = scene.launch();
  try {
    s.pq.forEach((_, i) => flight.signed(i + 1));
    flight.signed(0);
    const block = await admin(s, w, w.releaseData(BigInt(id), { to: h.to, value: BigInt(h.value) }), `Sent ${xdc(BigInt(h.value))} to ${short(h.to)}`);
    await flight.pass(block);
    s.held = s.held!.filter((x) => x.id !== id);
    store();
    say(`${xdc(BigInt(h.value))} arrived in block ${block}.`);
  } catch (e) { flight.abort(); throw e; }
}

async function setLimit(cap: bigint): Promise<void> {
  const s = saved!, w = await walletOf(s), a = s.account!, was = await w.read<bigint>(rpc, a, "capOf", [DEFAULT_CHANNEL]);
  const atOnce = cap !== 0n && (was === 0n || cap <= was);
  if (!atOnce) { s.nextCap = cap.toString(); store(); } // its value is needed to apply it
  say("Signing the limit with every key");
  await admin(s, w, w.setCapData(DEFAULT_CHANNEL, cap, await adminAuth(w, s, KIND.SET_CAP, Wallet.capPayload(DEFAULT_CHANNEL, cap))), atOnce ? `Daily limit set to ${xdc(cap)}` : "Limit change started");
  if (atOnce) { delete s.nextCap; store(); }
  say(atOnce ? `The daily limit is now ${xdc(cap)}.` : "The change waits one hour. Then open Daily limit and apply it.");
}
async function applyLimit(): Promise<void> {
  const s = saved!, w = await walletOf(s), cap = BigInt(s.nextCap!);
  await admin(s, w, w.applyCapData(DEFAULT_CHANNEL, cap), cap ? `Daily limit set to ${xdc(cap)}` : "Daily limit removed");
  delete s.nextCap;
  store();
  say(cap ? `The daily limit is now ${xdc(cap)}.` : "The daily limit is removed.");
}

async function freezeOn(): Promise<void> {
  const s = saved!, w = await walletOf(s), a = s.account!, secret = newSecret(), schemes = s.pq.map((k) => k.scheme);
  const scheme: SchemeName = chain.verifiers["SLH-DSA-128s"] ? "SLH-DSA-128s" : schemes[0]!;
  const seed = bytesToHex(crypto.getRandomValues(new Uint8Array(SCHEMES[scheme].seedBytes)));
  const key = (await keysOf([{ scheme, seed, verifier: chain.verifiers[scheme]! }]))[0]!;
  const ek = await generation({ secret: bytesToHex(secret), index: 0 }, schemes, 0), esc = await setOf(ek.ecdsa, ek.pq);
  // Both files are saved before anything is sent. Neither key is kept in this browser.
  download(`xdc-quantum-wallet-${chainId}-FREEZE.json`, { freezeFile: 1, chainId, account: a, scheme, seed } satisfies FreezeFile);
  await new Promise((f) => setTimeout(f, 700)); // some browsers drop the second of two downloads made at once
  download(`xdc-quantum-wallet-${chainId}-ESCAPE.json`, { escapeFile: 1, chainId, account: a, words: toWords(secret), schemes } satisfies EscapeFile);
  say("Signing with your keys, the freeze key and the escape keys. This can take a while.");
  const d = w.freezeSetupDigest(a, key, esc);
  const keySig = bytesToHex((await ask(scheme, seed, d)).sig!), proof = await signAll(ek.ecdsa, ek.pq, d);
  await admin(s, w, w.setFreezeData(key, keySig, esc, proof, await adminAuth(w, s, KIND.SET_FREEZE, Wallet.freezePayload(key, esc))), "Emergency freeze proposed");
  s.nextFreeze = { verifier: key.verifier, keyHash: keccak256(key.publicKey), escape: configHash(esc) };
  store();
  say("Almost done: the freeze starts to work after a one-hour wait, when you press Apply here. Move the FREEZE and ESCAPE files off this computer, to two different places.");
}
async function freezeApply(): Promise<void> {
  const s = saved!, w = await walletOf(s);
  await admin(s, w, w.applyFreezeData(s.nextFreeze!), "Emergency freeze set up");
  delete s.nextFreeze;
  store();
  say("Emergency freeze is on. Files made earlier no longer work.");
}
/** Freezes the wallet a freeze file is for. Works in any browser: it needs none of the wallet's own keys. */
async function useFreeze(f: FreezeFile): Promise<void> {
  if (f.chainId !== chainId) throw new Error(`That freeze file is for chain ${f.chainId}. This page is on ${chainId}.`);
  const w = new Wallet("v4", arts.v4, chainId, f.account, []), fees = saved?.fees ?? generatePrivateKey();
  const digest = w.freezeDigest(f.account, await w.read<bigint>(rpc, f.account, "freezeNonce"));
  say("Freezing the wallet");
  const publicKey = (await ask(f.scheme, f.seed)).publicKey!, sig = bytesToHex((await ask(f.scheme, f.seed, digest)).sig!);
  await admin({ chainId, kind: "v4", ecdsa: fees, fees, pq: [], account: f.account }, w, w.freezeData(publicKey, sig), "Wallet frozen");
  say(`The wallet ${short(f.account)} is frozen. Nothing can leave it. Use the escape file to move it to new keys.`);
}
async function useEscape(f: EscapeFile): Promise<void> {
  if (f.chainId !== chainId) throw new Error(`That escape file is for chain ${f.chainId}. This page is on ${chainId}.`);
  const secret = fromWords(f.words), sx = bytesToHex(secret), probe = new Wallet("v4", arts.v4, chainId, f.account, []);
  if (!(await probe.read<boolean>(rpc, f.account, "frozen"))) throw new Error("The escape file only works on a frozen wallet. Use the freeze file first.");
  if (saved?.account && saved.account !== f.account) throw new Error("This browser holds another wallet. Download its backup and remove it first.");
  const keys = await generation({ secret: sx, index: 0 }, f.schemes, 0), esc = await setOf(keys.ecdsa, keys.pq);
  const w = new Wallet("v4", arts.v4, chainId, esc.owner, esc.keys, NO_ENTRY_POINT, 0n, await probe.read<Hex>(rpc, f.account, "configId"));
  const s: Saved = { chainId, kind: "v4", ...keys, fees: await feesKey(secret, 0), secret: sx, index: 0, generation: 0, account: f.account, deployed: true, ...(chain.genesis ? { genesis: chain.genesis } : {}) };
  say("Moving the wallet to its new keys");
  await admin(s, w, w.escapeData(esc, await signAll(keys.ecdsa, keys.pq, w.rotationProofDigest(f.account, esc))), "Wallet moved to its escape keys");
  s.epoch = Number(await w.read<bigint>(rpc, f.account, "epoch"));
  saved = s;
  store();
  render();
  say("The wallet is safe on its new keys, and the old keys no longer work. Download a new backup. Your freeze file still works. The escape file is used up and recovery is off: set both up again.");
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
  delete s.nextFreeze;
  store();
  render();
  const oldRecovery = s.kind === "v3" && (await w.read<Hex>(rpc, s.account!, "recoveryConfig")) !== ZERO;
  say(oldRecovery ? "The new keys are now the wallet's keys. Your earlier recovery keys STILL work: if the old keys may have been stolen, open Recovery and replace them. Download a new backup file."
    : s.kind === "v4" ? "The new keys are now the wallet's keys. Recovery and the escape file are off now: set them up again. Download a new backup file."
    : "The new keys are now the wallet's keys. Download a new backup file.", oldRecovery);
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
  const kit: RecoveryKit = { recoveryKit: 1, chainId, account: s.account!, words: toWords(secret), schemes, verifiers: keys.pq.map((k) => k.verifier), kind: s.kind as "v3" | "v4" };
  download(`xdc-quantum-wallet-${chainId}-recovery.json`, kit); // before anything is sent: these keys are not stored here
  say("Signing with your keys and with the new recovery keys");
  const a = await adminAuth(w, s, KIND.SET_RECOVERY, Wallet.recoveryPayload(rec, MIN_RECOVERY_DELAY));
  const proof = await signAll(keys.ecdsa, keys.pq, w.recoveryProofDigest(s.account!, rec, MIN_RECOVERY_DELAY));
  await admin(s, w, w.setRecoveryData(rec, MIN_RECOVERY_DELAY, a, proof), "Recovery turned on");
  s.recEpoch = s.epoch ?? 0;
  store();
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
  const kind = kit.kind ?? "v3", art = arts[kind], probe = new Wallet(kind, art, chainId, kit.account, []);
  const [configId, seq] = await Promise.all([probe.read<Hex>(rpc, kit.account, "configId"), probe.read<bigint>(rpc, kit.account, "recoverySequence")]);
  const rs = fromWords(kit.words), rk = await generation({ secret: bytesToHex(rs), index: 0 }, kit.schemes, 0);
  const rec = await setOf(rk.ecdsa, rk.pq);
  const secret = newSecret(), sx = bytesToHex(secret), keys = await generation({ secret: sx, index: 0 }, kit.schemes, 0);
  const s: Saved = { chainId, kind, ...keys, fees: await feesKey(secret, 0), secret: sx, index: 0, generation: 0, account: kit.account, deployed: true,
    next: { ...keys, generation: 0, recovery: true }, ...(chain.genesis ? { genesis: chain.genesis } : {}) };
  saved = s;
  store();
  const w = new Wallet(kind, art, chainId, rec.owner, rec.keys, NO_ENTRY_POINT, 0n, configId), next = await setOf(keys.ecdsa, keys.pq);
  const deadline = now() + 900n;
  say("Signing with the recovery keys and with your new keys");
  const approval = await signAll(rk.ecdsa, rk.pq, w.authDigest(kit.account, KIND.RECOVER, 0n, seq, deadline, configHash(next)));
  const proof = await signAll(keys.ecdsa, keys.pq, w.rotationProofDigest(kit.account, next));
  await admin(s, w, w.proposeRecoveryData(rec, next, deadline, approval, proof), "Recovery started");
  render();
  say(`Recovery started. It can be finished after 7 days if the wallet's current keys do not stop it. Your backup words are new: open Backup and write them down now.`);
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
async function restoreWords(words: string, schemes: SchemeName[]): Promise<void> {
  if (!counterfactual()) throw new Error("This chain has no wallet address that comes from backup words. Restore from the backup file.");
  const secret = fromWords(words);
  let s = await plan(secret, schemes), code = await rpc.call<Hex>("eth_getCode", [s.account!, "latest"]);
  if (code === "0x" && s.kind === "v4") { // the words may belong to a wallet made before V4, which has another address
    const old = await plan(secret, schemes, "v3"), its = await rpc.call<Hex>("eth_getCode", [old.account!, "latest"]);
    if (its !== "0x" || (await rpc.balance(old.account!)) > 0n) { s = old; code = its; }
  }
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
    // extraData = 0x02 || rlp([round, [[hash, round, number], [votes], gap, signers, digest], ...])
    // Chains with layered leanXMSS votes (20236) leave [votes] empty: `signers` has one bit for each validator that signed.
    if (sliceHex(b.extraData, 0, 1) !== "0x02") return { info };
    const [, qc] = fromRlp(sliceHex(b.extraData, 1), "hex") as unknown as [Hex, [[Hex, Hex, Hex], Hex[], Hex, Hex?, Hex?]];
    const votes = qc[1], signers = qc[3], digest = qc[4];
    if (!votes.length && signers && digest) {
      const signed = BigInt(signers).toString(2).replaceAll("0", "").length;
      return { info, of: Number(qc[0][2]), cert: { signed, total, type: "layered leanXMSS", bytes: size(digest), digest: true } };
    }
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
      $("dot").className = "on";
      void refresh().catch(() => undefined);
    } else if (Date.now() / 1000 - (times.get(seen) ?? 0) > 20) { $("pace").textContent = "Latest block. The chain has paused."; $("dot").className = "bad"; }
  } catch { $("net").textContent = "Lost the connection to the chain. Retrying."; $("dot").className = "bad"; }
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
    ["Certificate", c ? `${c.signed}${c.total ? ` of ${c.total}` : ""} validators signed${c.type ? ` with ${c.type}` : ""}. ${c.digest ? `The next block's header keeps a ${num(c.bytes)}-byte digest of the votes.` : `It takes ${num(c.bytes)} bytes in the next block.`}` : "Not in yet. The next block carries it."],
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
const build = (early = false): Promise<void> => guarded(async () => {
  creating = !early && !saved?.account;
  try { await create(early); } finally { creating = false; render(); }
});
$("make").onclick = $("makeNow").onclick = () => void build();
$("early").onclick = () => void build(true);
$("haveOne").onclick = () => go("import");
$("back").onclick = () => go(panel ? PANELS[panel][1] : "");
$("goSend").onclick = () => { wrong(""); renderRecent(); go("send"); };
$("goReceive").onclick = () => go("receive");
$("goTest").onclick = () => go("test");
$("goBackup").onclick = () => go("backup");
for (const b of document.querySelectorAll<HTMLElement>("[data-go]")) b.onclick = () => go(b.dataset.go as Panel);
addEventListener("keydown", (e) => { if (e.key === "Escape" && panel && !sheet().open) $("back").click(); });
$("hush").onclick = () => say("");
$("sheetX").onclick = () => sheet().close();
sheet().onclick = (e) => { if (e.target === sheet()) sheet().close(); }; // a click beside the sheet
$("words").onsubmit = (e) => {
  e.preventDefault();
  void guarded(() => restoreWords($<HTMLTextAreaElement>("phrase").value, $<HTMLSelectElement>("wordset").value.split(",") as SchemeName[]).then(() => {
    $<HTMLTextAreaElement>("phrase").value = "";
    markSafe();
    go("");
  }));
};
$("reveal").onclick = () => {
  $("wordList").replaceChildren(...toWords(hexToBytes(saved!.secret!)).split(" ").map((w) => el("li", "", w)));
  $("reveal").hidden = true;
  $<HTMLButtonElement>("wordsDone").disabled = false;
};
$("wordsDone").onclick = () => { markSafe(); go(""); say("Backup saved. Keep the words offline."); };
$("propose").onclick = () => void guarded(proposeRotation);
$("applyRot").onclick = () => void guarded(applyRotation);
$("cancelRot").onclick = () => void guarded(cancelRotation);
$("recOn").onclick = () => void guarded(recoveryOn);
$("recStop").onclick = () => void guarded(recoveryStop);
$("recFinish").onclick = () => void guarded(recoveryFinish);
$("restore").onclick = $("freezeUse").onclick = () => $("file").click();
$("limitForm").onsubmit = (e) => {
  e.preventDefault();
  void guarded(async () => {
    const text = $<HTMLInputElement>("limitXdc").value.trim();
    if (!/^\d{1,15}(\.\d{1,18})?$/.test(text) || parseEther(text) === 0n) throw new Error("Enter a limit above zero, such as 100.");
    await setLimit(parseEther(text));
  });
};
$("limitOff").onclick = () => void guarded(() => setLimit(0n));
$("limitApply").onclick = () => void guarded(applyLimit);
$("freezeOn").onclick = () => void guarded(freezeOn);
$("freezeApply").onclick = () => void guarded(freezeApply);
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
  log({ text: "Received 25 XDC", ok: true, note: "From the test faucet", block: r.block, kind: "in", amount: "+25 XDC" });
  say("25 test XDC added.");
});
TABS.forEach((t, i) => {
  $(`tab${t}`).onclick = () => tab(t);
  $(`tab${t}`).onkeydown = (e) => {
    const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? 2 : 0;
    if (!step) return;
    const to = TABS[(i + step) % 3]!;
    tab(to);
    $(`tab${to}`).focus();
  };
});
$("more").onclick = () => { allRows = !allRows; renderLog(); };
for (const b of document.querySelectorAll<HTMLElement>("[data-part]")) b.onclick = () => { $<HTMLInputElement>("amount").value = formatEther((balance * BigInt(b.dataset.part!)) / 100n); };
const copyText = async (text: string): Promise<void> => { // the clipboard is missing on plain http, so fall back to showing it
  try { await navigator.clipboard.writeText(text); say("Address copied."); } catch { say(text); }
};
$("addr").onclick = $("copy").onclick = () => void copyText(saved!.account!);
$("copyXdc").onclick = () => void copyText(xdcForm(saved!.account!));
$("menu").onclick = () => {
  const item = (name: string, title: string, sub: string, work: () => void): HTMLElement => {
    const b = row(name, "", title, sub);
    b.onclick = () => { sheet().close(); work(); };
    return b;
  };
  openSheet("Menu",
    item("save", "Backup", "24 words or a file", () => go("backup")),
    item("file", "Open a file", "Freeze, escape, recovery or backup", () => { if (!busy) $("file").click(); }),
    item("remove", "Remove wallet", "Deletes the keys from this browser", () => { if (!busy) askForget(); }));
};
$("chain").onclick = $("otherChain").onclick = () => {
  const offline = (c: ChainState): boolean => c.reason.includes("no public RPC");
  const rank = (c: ChainState): number => (c.kind ? 0 : offline(c) ? 2 : 1);
  openSheet("Choose a network", ...[...chains].sort((a, b) => rank(a) - rank(b) || a.chainId - b.chainId).map((c) => {
    const b = row("chain", c.kind ? "coin" : "", `Chain ${c.chainId}`, c.kind ? (c.kind === "compact" ? "Wallet, payments only" : "Full wallet") : offline(c) ? "Offline" : "View only", c === chain ? icon("check") : undefined);
    b.disabled = offline(c);
    if (c === chain) b.setAttribute("aria-current", "true");
    b.onclick = () => { sheet().close(); if (c !== chain && !busy) location.hash = String(c.chainId); };
    return b;
  }));
};
addEventListener("hashchange", () => location.reload());
/** The payment on the review panel. */
let draft: { to: Address; value: bigint; wait: number } | undefined;
function renderRecent(): void {
  const list = [...new Set(rows.flatMap((x) => (x.to ? [x.to] : [])))].slice(0, 2);
  $("recent").hidden = !list.length;
  $("recent").replaceChildren("Recent", ...list.map((a) => {
    const b = el("button", "", short(a));
    b.type = "button";
    b.dataset.nav = "";
    b.onclick = () => { $<HTMLInputElement>("to").value = a; };
    return b;
  }));
}
const wrong = (text: string): void => { $("sendError").textContent = text; $("sendError").hidden = !text; };
$("send").oninput = () => wrong("");
$("send").onsubmit = (e) => {
  e.preventDefault();
  wrong("");
  void guarded(async () => {
    const to = $<HTMLInputElement>("to").value.trim().replace(/^xdc/i, "0x"), text = $<HTMLInputElement>("amount").value.trim();
    if (!isAddress(to)) return wrong("Enter a full address that starts with 0x or xdc. If you typed it by hand, check it for a mistake.");
    if (!/^\d+(\.\d{1,18})?$/.test(text) || parseEther(text) === 0n) return wrong("Enter an amount above zero, such as 1.5.");
    await refresh();
    if (parseEther(text) > balance) return wrong(`The wallet holds ${formatEther(balance)} XDC, which is less than that.`);
    const s = saved!, wait = s.kind === "v4" ? Number($<HTMLSelectElement>("hold").value) : 0;
    const price = BigInt(await rpc.call<Hex>("eth_gasPrice"));
    draft = { to: getAddress(to), value: parseEther(text), wait };
    $("cfAmount").textContent = `${text} XDC`;
    $("cfList").replaceChildren(...pairs([
      ["To", draft.to], ["Network", `Chain ${chainId}`], ["When", wait ? `Held ${wait / 60} minutes, you can undo it` : "Now"],
      ["Signed with", ["ECDSA", ...s.pq.map((k) => k.scheme)].join(", ")],
      ["Network fee", `About ${xdc(price * gasFor(s))}, from your fee balance${s.deployed === false ? ". Creating the wallet costs extra" : ""}`],
    ]));
    if (panel === "send") go("confirm");
  });
};
$("cfNo").onclick = () => go("send");
$("cfYes").onclick = () => {
  const d = draft;
  if (!d || busy) return;
  go("");
  tab("Activity");
  void guarded(async () => {
    try { if (d.wait) await hold(d.to, d.value, d.wait); else await pay(d.to, d.value); } catch (e) { go("send"); throw e; } // the form still has what was typed
    draft = undefined;
    for (const id of ["to", "amount"]) $<HTMLInputElement>(id).value = "";
    $<HTMLSelectElement>("hold").value = "0";
  });
};
$("attack").onsubmit = (e) => {
  e.preventDefault();
  void guarded(() => pay(privateKeyToAccount(generatePrivateKey()).address, parseEther("1"), Number($<HTMLSelectElement>("stolen").value)));
};
$("backup").onclick = () => {
  download(`xdc-quantum-wallet-${chainId}.json`, saved);
  markSafe();
  say("Backup downloaded. Anyone with that file can spend from this wallet.");
};
function askForget(): void {
  const yes = el("button", "danger", "Remove wallet"), no = el("button", "quiet", "Keep it");
  no.onclick = () => sheet().close();
  yes.onclick = () => {
    sheet().close();
    saved = undefined;
    store();
    rows = [];
    try { for (const x of ["log", "safe"]) localStorage.removeItem(`${slot()}-${x}`); } catch { /* nothing was kept */ }
    renderLog();
    tab("Tokens");
    go("");
    render();
    say("Wallet removed from this browser.");
  };
  openSheet("Remove this wallet?", el("p", "", isSafe() ? "You will need your backup to open it again." : "You have not backed it up. Without a backup nobody can open it again, and its XDC is lost."), el("div", "pair", no, yes));
}
$<HTMLInputElement>("file").onchange = (e) => {
  const input = e.target as HTMLInputElement, f = input.files?.[0];
  if (!f) return;
  void guarded(async () => {
    const text = await f.text().finally(() => { input.value = ""; });
    const kit = ((): RecoveryKit | null => { try { const k = JSON.parse(text) as RecoveryKit; return k?.recoveryKit === 1 && isAddress(k.account) ? k : null; } catch { return null; } })();
    panel = ""; // whatever the file is for, its result shows on the main panel
    show();
    if (kit) return recoveryStart(kit);
    const em = ((): Partial<FreezeFile & EscapeFile> | null => { try { return JSON.parse(text) as Partial<FreezeFile & EscapeFile>; } catch { return null; } })();
    if (em?.freezeFile === 1 && em.account && isAddress(em.account)) return useFreeze(em as FreezeFile);
    if (em?.escapeFile === 1 && em.account && isAddress(em.account)) return useEscape(em as EscapeFile);
    const s = parseSaved(text);
    if (s.chainId !== chainId) throw new Error(`That backup is for chain ${s.chainId}. This page is on ${chainId}.`);
    saved = s;
    store();
    if (s.account) markSafe();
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
  chain = all.find((c) => c.chainId === Number(wanted)) ?? all.find((c) => c.chainId === HOME_CHAIN && c.kind) ?? all.find((c) => c.kind) ?? all[0]!;
  chainId = chain.chainId;
  rpc = new Rpc(`/rpc/${chainId}`);
  chains = all;
  const offline = (c: ChainState): boolean => c.reason.includes("no public RPC");
  $("chainName").textContent = `Chain ${chainId}`;
  try {
    const t = localStorage.getItem(slot());
    if (t) saved = parseSaved(t);
    if (saved) rows = JSON.parse(localStorage.getItem(`${slot()}-log`) ?? "[]") as Row[];
    renderLog();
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
  $("wordset").replaceChildren(...[...document.querySelectorAll<HTMLLabelElement>(".pick")].filter((p) => !p.hidden)
    .map((p) => { const v = p.querySelector("input")!.value; return new Option(["ECDSA", ...v.split(",")].join(", "), v); }));
  render();
  if (offline(chain)) { say(chain.reason, true); return; }
  if (wanted && Number(wanted) !== chainId) say(`This app does not know chain ${wanted.slice(0, 20)}. It shows chain ${chainId} instead.`, true);
  // Not every chain offers this method, and some take a minute to say so. The page does not wait for it:
  // without it, it shows how many signed, not out of how many.
  void rpc.call<{ masternodes?: unknown[] } | null>("XDPoS_getV2BlockByNumber", ["latest"]).then(async (v) => {
    total = v?.masternodes?.length ?? (await rpc.call<{ MasternodesLen?: number } | null>("XDPoS_getMasternodesByNumber", ["latest"]))?.MasternodesLen ?? 0;
  }).catch(() => undefined);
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
      if (saved.kind !== "compact") go("change");
    }
  }
  await refresh();
}
start().catch((e) => say(message(e), true));
