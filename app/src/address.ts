// Wallet addresses that are known before the wallet exists. Same arithmetic as wallet_address.py.
//
// HybridDeployer.deployWithProof creates the wallet with CREATE2 from creation code that holds an
// EMPTY setup proof (the proof is handed over during creation). So the address depends on the keys,
// verifiers, delay, EntryPoint, chain and an index, and on nothing random: the backup words and the
// index give it back. It also depends on every byte of the compiled wallet code.
import { concatHex, encodeAbiParameters, getAddress, getContractAddress, keccak256, stringToHex, type Address, type Hex } from "viem";

const SALT_DOMAIN = keccak256(stringToHex("XDC-HybridAccount-v3-salt"));
const ZERO32: Hex = `0x${"00".repeat(32)}`;
export const SIGNERS = { type: "tuple[]", components: [{ name: "verifier", type: "address" }, { name: "keyHash", type: "bytes32" }] } as const;
export const SIGS = {
  type: "tuple",
  components: [
    { name: "v", type: "uint8" }, { name: "r", type: "bytes32" }, { name: "s", type: "bytes32" },
    { name: "pq", type: "tuple[]", components: [{ name: "key", type: "bytes" }, { name: "sig", type: "bytes" }] },
  ],
} as const;
export type Signers = { verifier: Address; keyHash: Hex }[];

export function salt(chainId: number, owner: Address, signers: Signers, index: number): Hex {
  return keccak256(encodeAbiParameters(
    [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, SIGNERS, { type: "uint256" }],
    [SALT_DOMAIN, BigInt(chainId), owner, signers, BigInt(index)],
  ));
}

/** Creation code with the empty proof (v = 0): the same bytes every time for the same keys. */
export function initCode(bytecode: Hex, owner: Address, signers: Signers, delay: bigint, entryPoint: Address): Hex {
  return concatHex([bytecode, encodeAbiParameters(
    [{ type: "address" }, SIGNERS, { type: "uint256" }, { type: "address" }, SIGS],
    [owner, signers, delay, entryPoint, { v: 0, r: ZERO32, s: ZERO32, pq: [] }],
  )]);
}

export function walletAddress(deployer: Address, saltHex: Hex, init: Hex): Address {
  return getContractAddress({ opcode: "CREATE2", from: deployer, salt: saltHex, bytecodeHash: keccak256(init) });
}

/** XDC's way to write an address: "xdc" in place of "0x", same checksum letters. */
export const xdcForm = (a: Address): string => `xdc${getAddress(a).slice(2)}`;

// xOne (xOneRS e43e5b7b, spec/execution/pq-tx.md, decision of 7 Dec 2026) derives NO address from a
// post-quantum key: a type 0x50 registration stores the key under an existing secp256k1 address in
// the registry at 0x...5050. This shows where; the wallet's money stays in the hybrid contract.
export const XONE_PQ_REGISTRY: Address = "0x0000000000000000000000000000000000005050";
/** pq_tx.rs owner_slot: keccak256(keccak256(key) || uint256(2)), which holds the address the key belongs to. */
export const xoneOwnerSlot = (key: Hex): Hex => keccak256(concatHex([keccak256(key), `0x${"00".repeat(31)}02`]));
