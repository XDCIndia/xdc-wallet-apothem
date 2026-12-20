// Checks the app's backup words, key derivation and wallet addresses against the vectors that the
// Python side (test_address.py) produced and checked against a real HybridDeployer.
// usage: node scripts/check-address.ts [../fixtures/address-vectors.json]
import { readFileSync } from "node:fs";
import { bytesToHex, keccak256, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { ecdsaKey, fromWords, schemeSeed, toWords } from "../src/backup.ts";
import { initCode, salt, walletAddress, xdcForm } from "../src/address.ts";
import { SCHEMES, type SchemeName } from "../src/schemes.ts";

interface Vector {
  secret: string; words: string; index: number; generation: number; chainId: number; schemes: string[]; seeds: string[];
  owner: Address; ecdsaKey: Hex; keyHashes: Hex[]; signers: [Address, Hex][]; delay: number; entryPoint: Address;
  deployer: Address; bytecode: Hex; salt: Hex; initCodeHash: Hex; address: Address;
}
const APP: Record<string, SchemeName> = {
  "ML-DSA-44": "ML-DSA-44", "ML-DSA-65": "ML-DSA-65", "ML-DSA-87": "ML-DSA-87", "SLH-DSA-SHA2-128s": "SLH-DSA-128s", "SLH-DSA-SHA2-192s": "SLH-DSA-192s",
};
const file = process.argv[2] ?? new URL("../../fixtures/address-vectors.json", import.meta.url);
const vectors = JSON.parse(readFileSync(file, "utf8")) as Vector[];
let pass = 0, fail = 0;
const check = (name: string, ok: boolean, detail = ""): void => {
  if (ok) pass++; else fail++;
  console.log(`  [${ok ? "PASS" : "FAIL"}] ${name}${detail ? "  " + detail : ""}`);
};

for (const v of vectors) {
  const at = `index ${v.index} generation ${v.generation}`;
  const secret = fromWords(v.words);
  check(`${at}: words give the secret`, bytesToHex(secret) === `0x${v.secret}`);
  check(`${at}: secret gives the same words`, toWords(secret) === v.words);
  const sk = await ecdsaKey(secret, v.index, v.generation);
  check(`${at}: ECDSA key and owner`, sk === v.ecdsaKey && privateKeyToAccount(sk).address === v.owner);
  for (const [i, py] of v.schemes.entries()) {
    const name = APP[py]!, s = SCHEMES[name];
    const full = await schemeSeed(secret, name, name.startsWith("SLH") ? s.seedBytes : 48, v.index, v.generation);
    check(`${at}: ${name} seed`, full === `0x${v.seeds[i]}`);
    // The real key from that seed, as the signer worker makes it, must hash to the Python key hash.
    const pk = s.impl.keygen(new Uint8Array(Buffer.from(full.slice(2, 2 + s.seedBytes * 2), "hex"))).publicKey;
    check(`${at}: ${name} public key equals Python's (keyHash)`, keccak256(pk) === v.keyHashes[i]);
  }
  const signers = v.signers.map(([verifier, keyHash]) => ({ verifier, keyHash }));
  const sl = salt(v.chainId, v.owner, signers, v.index);
  const init = initCode(v.bytecode, v.owner, signers, BigInt(v.delay), v.entryPoint);
  check(`${at}: salt`, sl === v.salt);
  check(`${at}: creation code hash`, keccak256(init) === v.initCodeHash);
  const a = walletAddress(v.deployer, sl, init);
  check(`${at}: address`, a === v.address, `${a} ${xdcForm(a)}`);
}
check("a mistyped word is refused", (() => { try { fromWords(vectors[0]!.words.replace(/^\S+/, "zoo")); return false; } catch { return true; } })());
console.log(`\n${pass} passed, ${fail} failed`);
process.exitCode = fail ? 1 : 0;
