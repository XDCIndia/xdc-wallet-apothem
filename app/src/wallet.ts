// Client side of the two wallet contracts. Every digest is computed here, not asked from the node,
// so a lying RPC cannot get a different payment signed.
//   v3       HybridAccountV3: checks its own keys when created, signers can be changed
//   compact  HybridAccountCompact: payments only, for chains that cap the fee of one transaction
import {
  bytesToHex, concatHex, decodeErrorResult, encodeAbiParameters, encodeFunctionData, keccak256, padHex, sha256, size, stringToHex, toHex,
  type Abi, type Address, type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import type { Rpc } from "./rpc.ts";
import { SCHEMES, type SchemeName } from "./schemes.ts";

export type Kind = "v3" | "compact";
export interface Artifact { abi: Abi; bytecode: Hex }
export interface Key { scheme: SchemeName; verifier: Address; publicKey: Uint8Array }
export interface Pay { to: Address; value: bigint; deadline: bigint }
/** An ECDSA signature plus one post-quantum signature per key, in key order. */
export interface Sigs { v: number; r: Hex; s: Hex; pq: Hex[] }
export interface Refusal { name: string; signer?: number }

const KIND_EXECUTE = 1;
const DOMAIN = sha256(stringToHex("XDC-HybridAccount-v3"));
const SETUP_DOMAIN = sha256(stringToHex("XDC-HybridAccount-v3-setup"));
const ROTATION_DELAY = 3600n;
const SIGNERS = { type: "tuple[]", components: [{ name: "verifier", type: "address" }, { name: "keyHash", type: "bytes32" }] } as const;
const SIGS = {
  type: "tuple",
  components: [
    { name: "v", type: "uint8" }, { name: "r", type: "bytes32" }, { name: "s", type: "bytes32" },
    { name: "pq", type: "tuple[]", components: [{ name: "key", type: "bytes" }, { name: "sig", type: "bytes" }] },
  ],
} as const;
const word = (v: bigint | number | Hex): Hex => padHex(typeof v === "string" ? v : toHex(v), { size: 32 });

/** A gas limit that covers one payment with these signatures. Falcon is checked in Solidity, which costs millions. */
export function payGas(kind: Kind, schemes: SchemeName[]): bigint {
  if (kind === "compact") return 1_400_000n;
  return 2_500_000n + schemes.reduce((a, s) => a + (s === "Falcon-512" ? 3_000_000n : s === "Falcon-1024" ? 6_000_000n : 0n), 0n);
}

export async function ecdsa(sk: Hex, digest: Hex): Promise<{ v: number; r: Hex; s: Hex }> {
  const sig = await privateKeyToAccount(sk).sign({ hash: digest }); // r || s || v, low s
  return { r: sig.slice(0, 66) as Hex, s: `0x${sig.slice(66, 130)}`, v: parseInt(sig.slice(130), 16) };
}

export class Wallet {
  readonly kind: Kind;
  readonly art: Artifact;
  readonly chainId: number;
  readonly owner: Address;
  readonly keys: Key[];
  constructor(kind: Kind, art: Artifact, chainId: number, owner: Address, keys: Key[]) {
    this.kind = kind; this.art = art; this.chainId = chainId; this.owner = owner; this.keys = keys;
  }

  private get signers(): { verifier: Address; keyHash: Hex }[] {
    return this.keys.map((k) => ({ verifier: k.verifier, keyHash: keccak256(k.publicKey) }));
  }
  private tuple(g: Sigs): { v: number; r: Hex; s: Hex; pq: { key: Hex; sig: Hex }[] } {
    return { v: g.v, r: g.r, s: g.s, pq: this.keys.map((k, i) => ({ key: bytesToHex(k.publicKey), sig: g.pq[i]! })) };
  }

  /** The fingerprint of the signer set that every signature is tied to. */
  config(): Hex {
    if (this.kind === "v3") return sha256(encodeAbiParameters([{ type: "uint64" }, { type: "address" }, SIGNERS], [0n, this.owner, this.signers]));
    return this.keys.reduce<Hex>(
      (c, k) => keccak256(concatHex([c, word(k.verifier), word(k.publicKey.length), word(SCHEMES[k.scheme].sigBytes), keccak256(k.publicKey)])),
      keccak256(word(this.owner)),
    );
  }

  /** v3 only: what every key signs so the contract can test them before it accepts the set. */
  setupDigest(): Hex {
    const config = sha256(encodeAbiParameters([{ type: "address" }, SIGNERS], [this.owner, this.signers]));
    return sha256(encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "bytes32" }, { type: "uint256" }], [SETUP_DOMAIN, BigInt(this.chainId), config, ROTATION_DELAY],
    ));
  }
  deployData(proof?: Sigs): Hex {
    if (this.kind === "compact") return concatHex([this.art.bytecode, this.config()]);
    if (!proof) throw new Error("This wallet needs a signature from every key to be created");
    return concatHex([this.art.bytecode, encodeAbiParameters(
      [{ type: "address" }, SIGNERS, { type: "uint256" }, SIGS], [this.owner, this.signers, ROTATION_DELAY, this.tuple(proof)],
    )]);
  }

  digest(account: Address, sequence: bigint, p: Pay): Hex {
    if (this.kind === "compact") {
      return keccak256(concatHex([
        padHex(stringToHex("XDC-Compact-v1"), { size: 32, dir: "right" }), word(this.chainId), word(account), this.config(),
        word(sequence), word(p.to), word(p.value), word(p.deadline),
      ]));
    }
    const payload = sha256(encodeAbiParameters([{ type: "address" }, { type: "uint256" }, { type: "bytes32" }], [p.to, p.value, sha256("0x")]));
    return sha256(encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "bytes32" }, { type: "uint8" },
        { type: "uint192" }, { type: "uint64" }, { type: "uint256" }, { type: "bytes32" }],
      [DOMAIN, BigInt(this.chainId), account, this.config(), KIND_EXECUTE, 0n, sequence, p.deadline, payload],
    ));
  }

  payData(p: Pay, g: Sigs): Hex {
    if (this.kind === "compact") {
      return concatHex([
        word(p.to), word(p.value), word(p.deadline), word(g.v), g.r, g.s, word(this.owner),
        ...this.keys.flatMap((k, i) => [word(k.verifier), word(k.publicKey.length), word(size(g.pq[i]!)), bytesToHex(k.publicKey), g.pq[i]!]),
      ]);
    }
    return encodeFunctionData({ abi: this.art.abi, functionName: "execute", args: [{ target: p.to, value: p.value, data: "0x" }, { channel: 0n, deadline: p.deadline, sigs: this.tuple(g) }] });
  }

  async sequence(rpc: Rpc, account: Address): Promise<bigint> {
    return BigInt(this.kind === "compact"
      ? await rpc.call<Hex>("eth_getStorageAt", [account, "0x0", "latest"])
      : await rpc.call<Hex>("eth_call", [{ to: account, data: encodeFunctionData({ abi: this.art.abi, functionName: "sequences", args: [0n] }) }, "latest"]));
  }

  /** Why the contract would refuse this call right now, or null if it would accept it. */
  async refusal(rpc: Rpc, from: Address, account: Address, data: Hex): Promise<Refusal | null> {
    const res = await rpc.raw("eth_call", [{ from, to: account, data, gas: "0xe4e1c0" }, "latest"]);
    if (!res.error) return null;
    const blob = JSON.stringify(res.error).match(/0x[0-9a-fA-F]{8,}/)?.[0] as Hex | undefined;
    if (!blob) throw new Error(res.error.message);
    if (this.kind === "compact") {
      const code = Number(BigInt(blob));
      if (code >= 16) return { name: "QuantumAuthFailed", signer: code - 16 };
      return { name: ["", "Expired", "WrongSignerSet", "ClassicalAuthFailed", "TransferFailed"][code] ?? "Refused" };
    }
    const d = decodeErrorResult({ abi: this.art.abi, data: blob });
    const first = d.args?.[0];
    return { name: d.errorName, ...(typeof first === "bigint" ? { signer: Number(first) } : {}) };
  }
}
