// Checks that a flaky node cannot make a payment look failed. Puts a faulty proxy in front of the app.
// usage: node scripts/check-faults.ts CHAIN_ID [http://localhost:PORT]
import { createServer } from "node:http";
import { parseEther } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { Rpc } from "../src/rpc.ts";

const chainId = Number(process.argv[2]), app = process.argv[3] ?? "http://localhost:20221";
let n = 0, dropped = 0, lost = 0;
const turnedAway = new Set<string>(); // sends refused once with 429, before they reach the app
const proxy = createServer(async (req, res) => {
  const parts: Buffer[] = [];
  for await (const c of req as AsyncIterable<Buffer>) parts.push(c);
  const body = Buffer.concat(parts).toString();
  const send = body.includes("eth_sendRawTransaction");
  if (!send && ++n % 3 === 0) { dropped++; res.writeHead(500).end(); return; }
  if (send && !turnedAway.has(body)) { turnedAway.add(body); res.writeHead(429).end(); return; }
  const r = await fetch(`${app}/rpc/${chainId}`, { method: "POST", body });
  const text = await r.text();
  if (send) { lost++; res.writeHead(502).end(); return; } // delivered, but the answer never comes back
  res.writeHead(r.status, { "content-type": "application/json" }).end(text);
}).listen(0, "127.0.0.1");
await new Promise((f) => proxy.once("listening", f));
const rpc = new Rpc(`http://127.0.0.1:${(proxy.address() as { port: number }).port}`);
const sk = generatePrivateKey(), from = privateKeyToAccount(sk).address, to = privateKeyToAccount(generatePrivateKey()).address;
const f = await fetch(`${app}/faucet/${chainId}`, { method: "POST", body: JSON.stringify({ to: from, kind: "fees" }) });
if (!f.ok) throw new Error(await f.text());
let good = 0;
for (let i = 1; i <= 5; i++) {
  const r = await rpc.receipt(await rpc.send(sk, chainId, { to, value: parseEther("0.01") }));
  if (r.status === "0x1" && (await rpc.balance(to)) === parseEther("0.01") * BigInt(i)) good++;
}
console.log(`${good}/5 payments reported correctly with ${dropped} failed reads and ${lost} lost send answers`);
proxy.close();
process.exit(good === 5 ? 0 : 1);
