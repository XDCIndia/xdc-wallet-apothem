// Every key of a wallet from one 32-byte secret, written down as 24 BIP-39 words.
// Byte for byte the derivation of wallet_backup.py, so the Python tools and this app restore the
// same keys, and so the same address (address.ts), from the same words:
//   seed(label) = HKDF-SHA256(secret, salt = none, info = "XDC-HybridAccount-v3/<index>/<label>")
// fixtures/address-vectors.json holds vectors that both sides are tested against.
import { bytesToHex, hexToBytes, sha256, type Hex } from "viem";
import { english } from "viem/accounts";
import type { SchemeName } from "./schemes.ts";

const ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

/** The names wallet_backup.py uses as labels. */
const LABEL: Record<SchemeName, string> = {
  "ML-DSA-44": "ML-DSA-44", "ML-DSA-65": "ML-DSA-65", "ML-DSA-87": "ML-DSA-87",
  "SLH-DSA-128s": "SLH-DSA-SHA2-128s", "SLH-DSA-192s": "SLH-DSA-SHA2-192s",
  "Falcon-512": "Falcon-512", "Falcon-1024": "Falcon-1024",
};

export function newSecret(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

/** 24 words: the secret, then the first byte of its SHA-256 as checksum, 11 bits a word. */
export function toWords(secret: Uint8Array): string {
  if (secret.length !== 32) throw new Error("The secret must be 32 bytes");
  let n = BigInt(bytesToHex(secret));
  n = (n << 8n) | BigInt(hexToBytes(sha256(secret))[0]!);
  const out: string[] = [];
  for (let i = 0; i < 24; i++) { out.unshift(english[Number(n & 2047n)]!); n >>= 11n; }
  return out.join(" ");
}

export function fromWords(words: string): Uint8Array {
  const list = words.toLowerCase().split(/\s+/).filter(Boolean);
  const bad = new Error("These are not 24 valid backup words. Check each word and their order.");
  if (list.length !== 24) throw bad;
  let n = 0n;
  for (const w of list) {
    const i = english.indexOf(w);
    if (i < 0) throw bad;
    n = (n << 11n) | BigInt(i);
  }
  const secret = hexToBytes(`0x${(n >> 8n).toString(16).padStart(64, "0")}`);
  if (Number(n & 255n) !== hexToBytes(sha256(secret))[0]) throw bad;
  return secret;
}

async function derive(secret: Uint8Array, label: string, index: number, size: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", secret as BufferSource, "HKDF", false, ["deriveBits"]);
  const info = new TextEncoder().encode(`XDC-HybridAccount-v3/${index}/${label}`);
  // No salt: RFC 5869 then uses HashLen zero bytes, which is what Python's HKDF(salt=None) does.
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info }, key, size * 8));
}

/** Generation 0 is the wallet as created; each key change in the app moves to the next one. */
const tag = (label: string, generation: number): string => (generation === 0 ? label : `${label}/g${generation}`);

/** The key seed the signer worker expects for `scheme`: the first `seedBytes` of the derived bytes. */
export async function schemeSeed(secret: Uint8Array, scheme: SchemeName, seedBytes: number, index: number, generation = 0): Promise<Hex> {
  const size = scheme === "SLH-DSA-192s" ? 72 : 48;
  return bytesToHex((await derive(secret, tag(LABEL[scheme], generation), index, size)).slice(0, seedBytes));
}

async function secp(secret: Uint8Array, label: string, index: number): Promise<Hex> {
  const d = (BigInt(bytesToHex(await derive(secret, label, index, 48))) % (ORDER - 1n)) + 1n;
  return `0x${d.toString(16).padStart(64, "0")}`;
}

/** The wallet's ECDSA key (wallet_backup.ecdsa_key). */
export const ecdsaKey = (secret: Uint8Array, index: number, generation = 0): Promise<Hex> => secp(secret, tag("ECDSA-secp256k1", generation), index);

/** The key that pays network fees. App only: the Python tools pay fees from their own account. */
export const feesKey = (secret: Uint8Array, index: number): Promise<Hex> => secp(secret, "fees-secp256k1", index);
