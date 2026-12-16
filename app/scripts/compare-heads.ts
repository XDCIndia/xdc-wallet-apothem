// Checks that every given node has the same block and state at a recent height, and is keeping up.
// usage: node scripts/compare-heads.ts URL...
import type { Hex } from "viem";
import { Rpc } from "../src/rpc.ts";
const nodes = process.argv.slice(2).map((u) => ({ u, rpc: new Rpc(u) }));
const tips = await Promise.all(nodes.map(async ({ u, rpc }) => ({ port: new URL(u).port, tip: Number(await rpc.call<Hex>("eth_blockNumber").catch(() => "0x0")) })));
const top = Math.max(...tips.map((t) => t.tip)), behind = tips.filter((t) => top - t.tip > 10);
const at = `0x${(Math.min(...tips.filter((t) => !behind.includes(t)).map((t) => t.tip)) - 1).toString(16)}`;
const got = await Promise.all(nodes.map(({ u, rpc }) => rpc.call<{ hash: Hex; stateRoot: Hex; receiptsRoot: Hex } | null>("eth_getBlockByNumber", [at, false]).then(
  (b) => ({ port: new URL(u).port, k: b ? b.hash + b.stateRoot + b.receiptsRoot : "missing" }), () => ({ port: new URL(u).port, k: "no answer" }))));
const groups = new Set(got.filter((g) => !behind.some((b) => b.port === g.port)).map((g) => g.k));
// A node that stopped is a failure even when the blocks it does have are right.
const ok = groups.size === 1 && !behind.length;
console.log(`${ok ? "same block, state and receipts" : "PROBLEM"} on ${nodes.length} nodes at ${Number(at)}`);
for (const b of behind) console.log(`  ${b.port} is ${top - b.tip} blocks behind, at ${b.tip}`);
if (groups.size > 1) console.log(got.map((g) => `${g.port} ${g.k.slice(0, 14)}`));
process.exit(ok ? 0 : 1);
