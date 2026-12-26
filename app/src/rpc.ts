// Small JSON-RPC client plus legacy-transaction sending. Works in the browser and in Node.
import { keccak256, toHex, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

export interface RpcReply { result?: unknown; error?: { code: number; message: string; data?: unknown } }
export interface Receipt { status: Hex; blockNumber: Hex; gasUsed: Hex; contractAddress: Address | null; transactionHash: Hex; logs?: { address: Address; topics: Hex[]; data: Hex }[] }

/** The server or node turned the request away because of too many requests. */
class Busy extends Error { constructor() { super("The network is busy. Wait a few seconds and try again."); } }

export class Rpc {
  readonly url: string;
  constructor(url: string) { this.url = url; }

  /**
   * Public nodes lose the odd request (1 in 70 measured), so anything except sending a transaction is
   * tried three times. Simple reads are answered within 3 s, so their first try gives up after 5 s.
   * HTTP 429 means the request was turned away and never reached a node, so everything waits and tries
   * again, sending included: the same signed transaction cannot run twice.
   */
  async raw(method: string, params: unknown[]): Promise<RpcReply> {
    const slow = /^eth_(call|estimateGas|sendRawTransaction)$/.test(method), last = method === "eth_sendRawTransaction" ? 0 : 2;
    for (let n = 0, busy = 0; ; n++) {
      try { return await this.once(method, params, slow ? 20_000 : [5_000, 10_000, 20_000][n]!); } catch (e) {
        if (e instanceof Busy && busy < 8) { n--; await new Promise((f) => setTimeout(f, 500 * ++busy)); continue; }
        if (n >= last) throw e;
        await new Promise((f) => setTimeout(f, 600));
      }
    }
  }

  private async once(method: string, params: unknown[], timeoutMs: number): Promise<RpcReply> {
    const r = await fetch(this.url, {
      method: "POST", headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(timeoutMs),
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    if (r.status === 429) throw new Busy();
    if (!r.ok) throw new Error(`The node answered HTTP ${r.status}`);
    return (await r.json()) as RpcReply;
  }

  async call<T>(method: string, params: unknown[] = []): Promise<T> {
    const r = await this.raw(method, params);
    if (r.error) throw new Error(`${method}: ${r.error.message}`);
    return r.result as T;
  }

  async balance(a: Address): Promise<bigint> { return BigInt(await this.call<Hex>("eth_getBalance", [a, "latest"])); }

  /**
   * Sends from a local key. Without `gas` the node's estimate plus 12% is used, up to the block gas limit.
   * Not 2^24: the xOne chains do not cap one transaction at 2^24 (EIP-7825), and since their gas repricing
   * creating a full wallet needs about 19.4M gas.
   */
  async send(sk: Hex, chainId: number, tx: { to?: Address; data?: Hex; value?: bigint; gas?: bigint }): Promise<Hex> {
    const from = privateKeyToAccount(sk);
    const body = { from: from.address, ...(tx.to ? { to: tx.to } : {}), data: tx.data ?? "0x", value: toHex(tx.value ?? 0n) };
    const [nonce, price, gas] = await Promise.all([
      this.call<Hex>("eth_getTransactionCount", [from.address, "pending"]),
      this.call<Hex>("eth_gasPrice"),
      tx.gas ?? Promise.all([this.call<Hex>("eth_estimateGas", [body]), this.call<{ gasLimit: Hex }>("eth_getBlockByNumber", ["latest", false])])
        .then(([g, b]) => { const x = (BigInt(g) * 112n) / 100n, max = BigInt(b.gasLimit); return x > max ? max : x; }),
    ]);
    const raw = await from.signTransaction({
      type: "legacy", chainId, nonce: Number(nonce), gasPrice: (BigInt(price) * 108n) / 100n, gas,
      to: tx.to ?? null, data: tx.data ?? "0x", value: tx.value ?? 0n,
    });
    // The hash is known before sending. If the connection fails the transaction may still have gone
    // through, so report the hash and let the receipt decide. A refusal by the node is a real error.
    const reply = await this.raw("eth_sendRawTransaction", [raw]).catch((e: unknown) => { if (e instanceof Busy) throw e; return null; });
    if (reply?.error && !/already known/i.test(reply.error.message)) throw new Error(`The node refused the transaction: ${reply.error.message}`);
    return keccak256(raw);
  }

  async receipt(hash: Hex, timeoutMs = 60_000): Promise<Receipt> {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      const r = await this.call<Receipt | null>("eth_getTransactionReceipt", [hash]).catch(() => null);
      if (r) return r;
      await new Promise((f) => setTimeout(f, 400));
    }
    throw new Error(`No answer from the chain after ${timeoutMs / 1000} s. The transaction may still arrive, so check the balance before you try again. ${hash}`);
  }
}
