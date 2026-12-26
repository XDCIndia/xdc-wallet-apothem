// Serves the page, forwards read-only and raw-transaction RPC calls per chain, and runs the test faucets.
// The local node has unlocked accounts, so only the methods listed here are let through.
// usage: node server/server.ts [PORT]
// LAN=1 serves the whole local network instead of this machine only. APP_HOSTS=a,b adds host names it answers to.
import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import { hostname, networkInterfaces } from "node:os";
import { extname, join, normalize } from "node:path";
import { promisify } from "node:util";
import { brotliCompress, constants, gzip } from "node:zlib";
import { isAddress, parseEther, type Address, type Hex } from "viem";
import type { ChainState } from "../src/chains.ts";
import { Rpc } from "../src/rpc.ts";

const port = Number(process.argv[2] ?? 20221);
const ALLOWED = new Set([
  "eth_chainId", "eth_blockNumber", "eth_gasPrice", "eth_getBalance", "eth_getCode", "eth_getStorageAt", "eth_call", "eth_estimateGas",
  "eth_getTransactionCount", "eth_getTransactionReceipt", "eth_getBlockByNumber", "eth_sendRawTransaction", "XDPoS_getV2BlockByNumber", "XDPoS_getMasternodesByNumber",
]);
const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2", ".json": "application/json", ".svg": "image/svg+xml",
};
const HOSTS = new Set([`localhost:${port}`, `127.0.0.1:${port}`, ...(process.env.APP_HOSTS ?? "").split(",").filter(Boolean)]);
const LAN = process.env.LAN === "1";
/** This machine's addresses on its local network. Tailscale's range (100.64.0.0/10) is left to `tailscale serve`. */
const lanAddresses = (): string[] => Object.values(networkInterfaces()).flatMap((n) => n ?? [])
  .filter((n) => n.family === "IPv4" && !n.internal && !/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(n.address)).map((n) => n.address);
/** Names this server answers to. The machine's own addresses are looked up each time, as they can change. */
function knownHost(host: string): boolean {
  if (HOSTS.has(host)) return true;
  if (!LAN) return false;
  return [...lanAddresses(), hostname().toLowerCase()].some((n) => host.toLowerCase() === `${n}:${port}`);
}
const PER_HOUR = 60; // faucet payments per chain
const VISITOR_PER_HOUR = 12; // faucet payments per visitor, all chains together
const HEAVY = new Set(["eth_call", "eth_estimateGas", "eth_sendRawTransaction"]);
// A V4 page reads about 12 contract values at once, and people in one office share an address.
const HEAVY_PER_SECOND = 8, HEAVY_BURST = 80, HEAVY_AT_ONCE = 24;

/** Who is asking, or null for this machine itself. A forwarded address is believed only from a proxy on this machine. */
function visitor(req: IncomingMessage): string | null {
  const from = (req.socket.remoteAddress ?? "unknown").replace(/^::ffff:/, "");
  if (from !== "127.0.0.1" && from !== "::1") return from;
  const h = req.headers["x-forwarded-for"];
  const last = (Array.isArray(h) ? h.join() : h)?.split(",").at(-1)?.trim(); // the entry our own proxy added
  return last || null;
}
/** Each visitor gets a steady number of requests a second with room for a burst, such as opening the page. */
const buckets = new Map<string, { left: number; at: number }>();
function allow(key: string, perSecond: number, burst: number): boolean {
  const now = Date.now(), b = buckets.get(key) ?? { left: burst, at: now };
  b.left = Math.min(burst, b.left + ((now - b.at) / 1000) * perSecond) - 1;
  b.at = now;
  buckets.set(key, b);
  if (b.left >= 0) return true;
  b.left = 0;
  return false;
}
setInterval(() => { for (const [k, b] of buckets) if (Date.now() - b.at > 3_600_000) buckets.delete(k); }, 600_000).unref();
let heavyNow = 0;

interface Chain { state: ChainState; rpc: Rpc; sk?: Hex; grants: number[]; queue: Promise<unknown> }
const chains = new Map<number, Chain>();

/** Re-read on every config request, so a newly prepared chain shows up without a restart. */
function loadChains(): ChainState[] {
  for (const f of readdirSync("state").filter((x) => /^chain-\d+\.json$/.test(x))) {
    const state = JSON.parse(readFileSync(join("state", f), "utf8")) as ChainState;
    const key = `state/faucet-${state.chainId}.json`, old = chains.get(state.chainId);
    const next: Chain = { state, rpc: new Rpc(state.rpc), grants: [], queue: Promise.resolve() };
    if (existsSync(key)) next.sk = (JSON.parse(readFileSync(key, "utf8")) as { sk: Hex }).sk;
    if (old) Object.assign(old, { state: next.state, rpc: next.rpc, sk: next.sk }); else chains.set(state.chainId, next);
  }
  return [...chains.values()].map((c) => c.state).sort((a, b) => a.chainId - b.chainId);
}
loadChains();

interface Asset { changed: number; etag: string; body: Buffer; packed?: { br: Buffer; gzip: Buffer } }
const assets = new Map<string, Promise<Asset>>();
const [br, gz] = [promisify(brotliCompress), promisify(gzip)];
/** A file of the page, packed once for each version of it. */
async function asset(file: string): Promise<Asset> {
  const path = join("public", file), changed = (await stat(path)).mtimeMs, known = assets.get(path);
  if (known && (await known.catch(() => null))?.changed === changed) return known;
  const made = (async (): Promise<Asset> => {
    const body = await readFile(path), etag = `W/"${createHash("sha256").update(body).digest("base64url").slice(0, 22)}"`;
    if (!/\.(html|js|css|svg|json)$/.test(file)) return { changed, etag, body }; // fonts are packed already
    return { changed, etag, body, packed: { br: await br(body, { params: { [constants.BROTLI_PARAM_QUALITY]: 9 } }), gzip: await gz(body) } };
  })();
  assets.set(path, made);
  made.catch(() => assets.delete(path));
  return made;
}

function reply(res: ServerResponse, code: number, body: unknown): void {
  res.writeHead(code, { "content-type": "application/json" }).end(JSON.stringify(body));
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const parts: Buffer[] = [];
  let size = 0;
  for await (const c of req as AsyncIterable<Buffer>) {
    size += c.length;
    if (size > 300_000) throw new Error("Request too large");
    parts.push(c);
  }
  const v = JSON.parse(Buffer.concat(parts).toString("utf8")) as unknown;
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("Expected one JSON object");
  return v as Record<string, unknown>;
}

async function grant(c: Chain, to: Address, kind: unknown): Promise<unknown> {
  const sk = c.sk;
  if (!sk || !c.state.kind) throw new Error("This chain has no faucet");
  const now = Date.now();
  c.grants = c.grants.filter((t) => now - t < 3_600_000);
  if (c.grants.length >= PER_HOUR) throw new Error("The faucet has reached its hourly limit");
  c.grants.push(now);
  let value = parseEther("25");
  if (kind === "fees") { // enough to create the wallet and make several payments at today's gas price
    const need = BigInt(await c.rpc.call<Hex>("eth_gasPrice")) * (c.state.kind === "v4" ? 52_000_000n : c.state.kind === "v3" ? 32_000_000n : 6_000_000n), least = parseEther("2");
    value = need > least ? need : least;
  }
  const job = c.queue.then(async () => c.rpc.receipt(await c.rpc.send(sk, c.state.chainId, { to, value }))); // one at a time, so nonces never clash
  c.queue = job.catch(() => undefined);
  const r = await job;
  if (r.status !== "0x1") throw new Error("The faucet payment failed");
  return { hash: r.transactionHash, block: Number(r.blockNumber) };
}

const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
  try {
    // Refuse other hosts and origins so a website open in the same browser cannot use this server.
    const origin = req.headers.origin, host = req.headers.host ?? "";
    if (!knownHost(host) || (origin && origin.replace(/^https?:\/\//, "") !== host)) return reply(res, 403, { error: "Wrong host" });
    const path = new URL(req.url ?? "/", "http://x").pathname;
    const api = path.match(/^\/(rpc|faucet)\/(\d+)$/);
    if (req.method === "POST" && api) {
      const c = chains.get(Number(api[2]));
      if (!c) return reply(res, 404, { error: "Unknown chain" });
      const who = visitor(req);
      if (who && !allow(`all ${who}`, 30, 300)) return reply(res, 429, { error: "Too many requests. Wait a few seconds." });
      const q = await readJson(req);
      if (api[1] === "faucet") {
        if (typeof q.to !== "string" || !isAddress(q.to)) return reply(res, 400, { error: "Not an address" });
        if (who && !allow(`faucet ${who}`, VISITOR_PER_HOUR / 3600, VISITOR_PER_HOUR)) return reply(res, 429, { error: "You have reached the faucet limit. Try again in an hour." });
        return reply(res, 200, await grant(c, q.to, q.kind));
      }
      if (typeof q.method !== "string" || !ALLOWED.has(q.method)) return reply(res, 403, { jsonrpc: "2.0", id: 1, error: { code: -32601, message: "Method not allowed" } });
      const params = Array.isArray(q.params) ? q.params : [];
      if (!HEAVY.has(q.method)) return reply(res, 200, { jsonrpc: "2.0", id: 1, ...(await c.rpc.raw(q.method, params)) });
      if (who && (heavyNow >= HEAVY_AT_ONCE || !allow(`heavy ${who}`, HEAVY_PER_SECOND, HEAVY_BURST))) return reply(res, 429, { error: "Too many requests. Wait a few seconds." });
      heavyNow++;
      try { return reply(res, 200, { jsonrpc: "2.0", id: 1, ...(await c.rpc.raw(q.method, params)) }); } finally { heavyNow--; }
    }
    if (req.method !== "GET") return reply(res, 405, { error: "Method not allowed" });
    if (path === "/api/config") return reply(res, 200, loadChains().map(({ rpc: _, ...s }) => s));
    const file = normalize(path === "/" ? "/index.html" : path);
    const a = file.includes("..") ? null : await asset(file).catch(() => null);
    if (!a) return reply(res, 404, { error: "Not found" });
    // no-cache means "ask first": a browser that has this version gets an empty 304 answer.
    const same = { etag: a.etag, "cache-control": "no-cache", vary: "accept-encoding" };
    if (req.headers["if-none-match"] === a.etag) return void res.writeHead(304, same).end();
    const takes = String(req.headers["accept-encoding"] ?? ""), how = a.packed && (/\bbr\b/.test(takes) ? "br" : /\bgzip\b/.test(takes) ? "gzip" : undefined);
    const body = how ? a.packed![how] : a.body;
    res.writeHead(200, {
      ...same, ...(how ? { "content-encoding": how } : {}), "content-length": body.length,
      "content-type": TYPES[extname(file)] ?? "application/octet-stream", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer",
      "content-security-policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-ancestors 'none'",
    }).end(body);
  } catch (e) {
    console.error(new Date().toISOString(), req.url, e instanceof Error ? e.message : e);
    if (!res.headersSent) reply(res, 500, { error: e instanceof Error ? e.message : "Server error" });
  }
};

createServer(handle).listen(port, "127.0.0.1", () => console.log(`${chains.size} chains on http://localhost:${port}`));
if (LAN) {
  const open = new Set<string>();
  const follow = (): void => { // the router can give this machine a new address at any time
    for (const a of lanAddresses()) {
      if (open.has(a)) continue;
      open.add(a);
      const s = createServer(handle).listen(port, a, () => console.log(`local network: http://${a}:${port}`));
      s.on("error", (e) => { console.error(`cannot listen on ${a}: ${e.message}`); open.delete(a); });
    }
  };
  follow();
  setInterval(follow, 30_000);
}
