// Client side of the two wallet contracts. Every digest is computed here, not asked from the node,
// so a lying RPC cannot get a different payment signed.
//   v3       HybridAccountV3 (the root contract: rotation, recovery, ERC-4337, ERC-1271): checks
//            its own keys when created, signers can be changed
//   compact  HybridAccountCompact: payments only, for chains that cap the fee of one transaction
import {
  bytesToHex, concatHex, decodeErrorResult, decodeFunctionResult, encodeAbiParameters, encodeFunctionData, keccak256, padHex, sha256, size, stringToHex, toHex,
  type Abi, type Address, type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { initCode, salt, walletAddress, SIGNERS, SIGS } from "./address.ts";
import type { Rpc } from "./rpc.ts";
import { SCHEMES, type SchemeName } from "./schemes.ts";

export type Kind = "v3" | "compact";
export interface Artifact { abi: Abi; bytecode: Hex }
export interface Key { scheme: SchemeName; verifier: Address; publicKey: Uint8Array }
export interface Pay { to: Address; value: bigint; deadline: bigint }
/** An ECDSA signature plus one post-quantum signature per key, in key order. */
export interface Sigs { v: number; r: Hex; s: Hex; pq: Hex[] }
export interface Refusal { name: string; signer?: number }

export const KIND = { EXECUTE: 1, ROTATE: 4, CANCEL_ROTATION: 5, SET_RECOVERY: 8, CANCEL_RECOVERY: 9, RECOVER: 10 } as const;
const DOMAIN = sha256(stringToHex("XDC-HybridAccount-v3"));
const SETUP_DOMAIN = sha256(stringToHex("XDC-HybridAccount-v3-setup"));
export const ROTATION_DELAY = 3600n;
export const MIN_RECOVERY_DELAY = 7n * 24n * 3600n;
export const NO_ENTRY_POINT: Address = "0x0000000000000000000000000000000000000000";
const ZERO32: Hex = `0x${"00".repeat(32)}`;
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

/** The signer set of a wallet other than this one's current set: a rotation target or a recovery set. */
export interface KeySet { owner: Address; keys: Key[] }
const signersOf = (keys: Key[]): { verifier: Address; keyHash: Hex }[] => keys.map((k) => ({ verifier: k.verifier, keyHash: keccak256(k.publicKey) }));
const tupleOf = (keys: Key[], g: Sigs): { v: number; r: Hex; s: Hex; pq: { key: Hex; sig: Hex }[] } =>
  ({ v: g.v, r: g.r, s: g.s, pq: keys.map((k, i) => ({ key: bytesToHex(k.publicKey), sig: g.pq[i]! })) });
/** sha256(abi.encode(owner, signers)): HybridAccountV3.configHash. */
export const configHash = (set: KeySet): Hex => sha256(encodeAbiParameters([{ type: "address" }, SIGNERS], [set.owner, signersOf(set.keys)]));
/** An authorisation: channel, deadline and every signature of the current set. */
export interface Auth { channel: bigint; deadline: bigint; sigs: Sigs }

export class Wallet {
  readonly kind: Kind;
  readonly art: Artifact;
  readonly chainId: number;
  readonly owner: Address;
  readonly keys: Key[];
  /** v3: fixed for life at creation, zero when ERC-4337 is off. */
  readonly entryPoint: Address;
  /** v3: how many signer changes (rotation or recovery) the wallet has applied. */
  readonly epoch: bigint;
  /**
   * v3: the chain's configId, for a recovery started by keys that are not this wallet's current set
   * (the new owner does not know the old keys). A wrong value only makes the signatures fail.
   */
  readonly configId?: Hex;
  constructor(kind: Kind, art: Artifact, chainId: number, owner: Address, keys: Key[], entryPoint: Address = NO_ENTRY_POINT, epoch = 0n, configId?: Hex) {
    this.kind = kind; this.art = art; this.chainId = chainId; this.owner = owner; this.keys = keys; this.entryPoint = entryPoint; this.epoch = epoch;
    if (configId) this.configId = configId;
  }

  private get signers(): { verifier: Address; keyHash: Hex }[] { return signersOf(this.keys); }
  private tuple(g: Sigs): { v: number; r: Hex; s: Hex; pq: { key: Hex; sig: Hex }[] } { return tupleOf(this.keys, g); }

  /** The fingerprint of the signer set that every signature is tied to (configId on the chain). */
  config(): Hex {
    if (this.kind === "v3") return this.configId ?? sha256(encodeAbiParameters([{ type: "uint64" }, { type: "address" }, SIGNERS], [this.epoch, this.owner, this.signers]));
    return this.keys.reduce<Hex>(
      (c, k) => keccak256(concatHex([c, word(k.verifier), word(k.publicKey.length), word(SCHEMES[k.scheme].sigBytes), keccak256(k.publicKey)])),
      keccak256(word(this.owner)),
    );
  }

  /** v3 only: what every key signs so the contract can test them before it accepts the set. */
  setupDigest(): Hex {
    const config = sha256(encodeAbiParameters([{ type: "address" }, SIGNERS], [this.owner, this.signers]));
    return sha256(encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "bytes32" }, { type: "uint256" }, { type: "address" }],
      [SETUP_DOMAIN, BigInt(this.chainId), config, ROTATION_DELAY, this.entryPoint],
    ));
  }
  deployData(proof?: Sigs): Hex {
    if (this.kind === "compact") return concatHex([this.art.bytecode, this.config()]);
    if (!proof) throw new Error("This wallet needs a signature from every key to be created");
    return concatHex([this.art.bytecode, encodeAbiParameters(
      [{ type: "address" }, SIGNERS, { type: "uint256" }, { type: "address" }, SIGS], [this.owner, this.signers, ROTATION_DELAY, this.entryPoint, this.tuple(proof)],
    )]);
  }

  /** v3 only: the address HybridDeployer.deployWithProof will create this wallet at. Known before any signature. */
  futureAddress(deployer: Address, index: number): Address {
    return walletAddress(deployer, salt(this.chainId, this.owner, this.signers, index), initCode(this.art.bytecode, this.owner, this.signers, ROTATION_DELAY, this.entryPoint));
  }
  /** Calldata for HybridDeployer.deployWithProof: the creation code holds no proof, `proof` is handed over. */
  deployWithProofData(deployerAbi: Abi, index: number, proof: Sigs): Hex {
    return encodeFunctionData({ abi: deployerAbi, functionName: "deployWithProof", args: [
      salt(this.chainId, this.owner, this.signers, index), initCode(this.art.bytecode, this.owner, this.signers, ROTATION_DELAY, this.entryPoint),
      encodeAbiParameters([SIGS], [this.tuple(proof)]),
    ] });
  }

  // ---------------------------------------------------------- v3 signer changes
  /** HybridAccountV3.digest for any kind. */
  authDigest(account: Address, kind: number, channel: bigint, sequence: bigint, deadline: bigint, payload: Hex): Hex {
    return sha256(encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "bytes32" }, { type: "uint8" },
        { type: "uint192" }, { type: "uint64" }, { type: "uint256" }, { type: "bytes32" }],
      [DOMAIN, BigInt(this.chainId), account, this.config(), kind, channel, sequence, deadline, payload],
    ));
  }
  /** What a NEW set signs to prove it works before a rotation or recovery to it is accepted. */
  rotationProofDigest(account: Address, next: KeySet): Hex {
    return sha256(encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "bytes32" }, { type: "bytes32" }],
      [SETUP_DOMAIN, BigInt(this.chainId), account, this.config(), configHash(next)],
    ));
  }
  /** What a recovery set signs to prove that it works before setRecovery accepts it. */
  recoveryProofDigest(account: Address, recovery: KeySet, delay: bigint): Hex {
    return sha256(encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint256" }, { type: "uint8" }],
      [SETUP_DOMAIN, BigInt(this.chainId), account, this.config(), configHash(recovery), delay, KIND.SET_RECOVERY],
    ));
  }
  /** The payload the current set signs for setRecovery. */
  static recoveryPayload(recovery: KeySet | null, delay: bigint): Hex {
    return sha256(encodeAbiParameters([{ type: "bytes32" }, { type: "uint256" }], [recovery ? configHash(recovery) : ZERO32, delay]));
  }
  private call(fn: string, args: unknown[]): Hex { return encodeFunctionData({ abi: this.art.abi, functionName: fn, args } as never); }
  private auth(a: Auth): { channel: bigint; deadline: bigint; sigs: ReturnType<typeof tupleOf> } { return { channel: a.channel, deadline: a.deadline, sigs: this.tuple(a.sigs) }; }

  proposeRotationData(next: KeySet, a: Auth, proof: Sigs): Hex {
    return this.call("proposeRotation", [next.owner, signersOf(next.keys), this.auth(a), tupleOf(next.keys, proof)]);
  }
  cancelRotationData(a: Auth): Hex { return this.call("cancelRotation", [this.auth(a)]); }
  applyRotationData(next: KeySet): Hex { return this.call("applyRotation", [next.owner, signersOf(next.keys)]); }
  setRecoveryData(recovery: KeySet, delay: bigint, a: Auth, proof: Sigs): Hex {
    return this.call("setRecovery", [recovery.owner, signersOf(recovery.keys), delay, this.auth(a), tupleOf(recovery.keys, proof)]);
  }
  cancelRecoveryData(a: Auth): Hex { return this.call("cancelRecovery", [this.auth(a)]); }
  /** `approval` is signed by the recovery set over authDigest(KIND.RECOVER, 0, recoverySequence, deadline, configHash(next)). */
  proposeRecoveryData(recovery: KeySet, next: KeySet, deadline: bigint, approval: Sigs, proof: Sigs): Hex {
    return this.call("proposeRecovery", [recovery.owner, signersOf(recovery.keys), next.owner, signersOf(next.keys), deadline, tupleOf(recovery.keys, approval), tupleOf(next.keys, proof)]);
  }
  applyRecoveryData(next: KeySet): Hex { return this.call("applyRecovery", [next.owner, signersOf(next.keys)]); }

  /** A view function of the wallet, read through the RPC. */
  async read<T>(rpc: Rpc, account: Address, fn: string, args: unknown[] = []): Promise<T> {
    const out = await rpc.call<Hex>("eth_call", [{ to: account, data: this.call(fn, args) }, "latest"]);
    return decodeFunctionResult({ abi: this.art.abi, functionName: fn, data: out } as never) as T;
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
      [DOMAIN, BigInt(this.chainId), account, this.config(), KIND.EXECUTE, 0n, sequence, p.deadline, payload],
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

  async sequence(rpc: Rpc, account: Address, channel = 0n): Promise<bigint> {
    return BigInt(this.kind === "compact"
      ? await rpc.call<Hex>("eth_getStorageAt", [account, "0x0", "latest"])
      : await rpc.call<Hex>("eth_call", [{ to: account, data: encodeFunctionData({ abi: this.art.abi, functionName: "sequences", args: [channel] }) }, "latest"]));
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
