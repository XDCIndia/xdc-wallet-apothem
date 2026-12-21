// The post-quantum signatures this wallet can use, and what checks each one on the chain.
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { falcon1024padded, falcon512padded } from "@noble/post-quantum/falcon.js";
import { slh_dsa_sha2_128s, slh_dsa_sha2_192s } from "@noble/post-quantum/slh-dsa.js";
import type { Address } from "viem";

export type SchemeName = "ML-DSA-65" | "SLH-DSA-128s" | "ML-DSA-44" | "Falcon-512" | "Falcon-1024" | "ML-DSA-87" | "SLH-DSA-192s";

interface Impl {
  keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(msg: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array): boolean;
}

export interface Scheme {
  name: SchemeName;
  /** Native check. Null for Falcon, which is checked by FalconVerifier.sol and works on any chain. */
  precompile: Address | null;
  /** Set when `precompile` is xOne's generic PQ_VERIFY (0x0101): the scheme id it is called with. */
  schemeId?: number;
  pkBytes: number;
  sigBytes: number;
  seedBytes: number;
  impl: Impl;
}

const at = (n: string): Address => `0x${n.padStart(40, "0")}`;

/** FalconVerifier.sol and the xOne nets mark signatures 0x20 | logn, the library 0x30 | logn. The rest is the same. */
const falcon = (f: typeof falcon512padded): Impl => {
  const mark = (sig: Uint8Array, from: number, to: number): Uint8Array => {
    if (sig[0]! >> 4 !== from) throw new Error("Unexpected Falcon signature header");
    const out = sig.slice();
    out[0] = (to << 4) | (sig[0]! & 15);
    return out;
  };
  return { keygen: (seed) => f.keygen(seed), sign: (m, sk) => mark(f.sign(m, sk), 3, 2), verify: (sig, m, pk) => f.verify(mark(sig, 2, 3), m, pk) };
};

export const SCHEMES: Record<SchemeName, Scheme> = {
  "ML-DSA-65": { name: "ML-DSA-65", precompile: at("0113"), pkBytes: 1952, sigBytes: 3309, seedBytes: 32, impl: ml_dsa65 },
  "SLH-DSA-128s": { name: "SLH-DSA-128s", precompile: at("0115"), pkBytes: 32, sigBytes: 7856, seedBytes: 48, impl: slh_dsa_sha2_128s },
  "ML-DSA-44": { name: "ML-DSA-44", precompile: at("0120"), pkBytes: 1312, sigBytes: 2420, seedBytes: 32, impl: ml_dsa44 },
  "Falcon-512": { name: "Falcon-512", precompile: null, pkBytes: 897, sigBytes: 666, seedBytes: 48, impl: falcon(falcon512padded) },
  "Falcon-1024": { name: "Falcon-1024", precompile: null, pkBytes: 1793, sigBytes: 1280, seedBytes: 48, impl: falcon(falcon1024padded) },
  // Only through xOne's generic PQ_VERIFY at 0x0101 (ids measured on 5051).
  "ML-DSA-87": { name: "ML-DSA-87", precompile: at("0101"), schemeId: 0x03, pkBytes: 2592, sigBytes: 4627, seedBytes: 32, impl: ml_dsa87 },
  "SLH-DSA-192s": { name: "SLH-DSA-192s", precompile: at("0101"), schemeId: 0x0c, pkBytes: 48, sigBytes: 16224, seedBytes: 72, impl: slh_dsa_sha2_192s },
};

/**
 * Whether a scheme is still advised. "deprecated" makes the app warn on every visit and open the key
 * change, which always stays possible: a deprecated scheme never blocks rotating away from it.
 * A chain's setup state may override this list (`ChainState.deprecated`), for example after a
 * published break or a verifier bug.
 */
export type SchemeStatus = { status: "ok" | "deprecated"; note: string };
export const SCHEME_STATUS: Record<SchemeName, SchemeStatus> = {
  "ML-DSA-44": { status: "ok", note: "FIPS 204, NIST category 2" },
  "ML-DSA-65": { status: "ok", note: "FIPS 204, NIST category 3" },
  "ML-DSA-87": { status: "ok", note: "FIPS 204, NIST category 5" },
  "SLH-DSA-128s": { status: "ok", note: "FIPS 205, hash-based" },
  "SLH-DSA-192s": { status: "ok", note: "FIPS 205, hash-based" },
  "Falcon-512": { status: "ok", note: "FN-DSA draft (FIPS 206 not final), checked in Solidity" },
  "Falcon-1024": { status: "ok", note: "FN-DSA draft (FIPS 206 not final), checked in Solidity" },
};
/** The schemes among `used` that are deprecated, after the chain's own overrides. */
export function deprecatedIn(used: SchemeName[], overrides: Partial<Record<SchemeName, string>> = {}): { scheme: SchemeName; note: string }[] {
  return used.flatMap((s) => {
    const o = overrides[s];
    if (o !== undefined) return [{ scheme: s, note: o }];
    return SCHEME_STATUS[s].status === "deprecated" ? [{ scheme: s, note: SCHEME_STATUS[s].note }] : [];
  });
}
