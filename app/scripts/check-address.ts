// Checks the app's backup words, key derivation and wallet addresses against the vectors that the
// Python side (test_address.py) produced and checked against a real HybridDeployer.
// usage: node scripts/check-address.ts [../fixtures/address-vectors.json]
import { readFileSync } from "node:fs";
import { bytesToHex, keccak256, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { ecdsaKey, fromWords, schemeSeed, toWords } from "../src/backup.ts";
import { initCode, salt, walletAddress, xdcForm } from "../src/address.ts";
import { SCHEMES, SCHEME_STATUS, deprecatedIn, type SchemeName } from "../src/schemes.ts";
import { KIND, MIN_RECOVERY_DELAY, Wallet, configHash, type Artifact, type Key } from "../src/wallet.ts";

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
// Digests of app/src/wallet.ts against the values the root HybridAccountV3 returned (test_address.py part 5).
interface Digests {
  chainId: number; account: Address; words: string; schemes: string[]; verifiers: Address[]; owner: Address; nextOwner: Address;
  configId: Hex; setupDigest: Hex; configHashNext: Hex; rotateDigest: Hex; rotationProofDigest: Hex; recoveryProofDigest: Hex; recoveryPayload: Hex;
}
const dv = JSON.parse(readFileSync(new URL("../../fixtures/wallet-digest-vectors.json", import.meta.url), "utf8")) as Digests;
{
  const secret = fromWords(dv.words);
  const keysAt = async (g: number): Promise<{ owner: Address; keys: Key[] }> => {
    const keys: Key[] = [];
    for (const [i, py] of dv.schemes.entries()) {
      const name = APP[py]!, s = SCHEMES[name];
      const seed = await schemeSeed(secret, name, s.seedBytes, 0, g);
      keys.push({ scheme: name, verifier: dv.verifiers[i]!, publicKey: s.impl.keygen(new Uint8Array(Buffer.from(seed.slice(2), "hex"))).publicKey });
    }
    return { owner: privateKeyToAccount(await ecdsaKey(secret, 0, g)).address, keys };
  };
  const cur = await keysAt(0), next = await keysAt(1);
  const w = new Wallet("v3", { abi: [], bytecode: "0x" } as Artifact, dv.chainId, cur.owner, cur.keys);
  const acct = dv.account;
  check("digest: owner and next owner", cur.owner === dv.owner && next.owner === dv.nextOwner);
  check("digest: configId (epoch 0)", w.config() === dv.configId);
  check("digest: setupDigest with the EntryPoint argument", w.setupDigest() === dv.setupDigest);
  check("digest: configHash of the next set", configHash(next) === dv.configHashNext);
  check("digest: rotation authorisation", w.authDigest(acct, KIND.ROTATE, 1n, 0n, 2n ** 40n, configHash(next)) === dv.rotateDigest);
  check("digest: rotation proof", w.rotationProofDigest(acct, next) === dv.rotationProofDigest);
  check("digest: recovery proof", w.recoveryProofDigest(acct, next, MIN_RECOVERY_DELAY) === dv.recoveryProofDigest);
  check("digest: setRecovery payload", Wallet.recoveryPayload(next, MIN_RECOVERY_DELAY) === dv.recoveryPayload);
}
// Scheme status list: a chain override marks a scheme deprecated; the page then warns and opens Change keys.
check("status: no scheme is deprecated by default", Object.values(SCHEME_STATUS).every((x) => x.status === "ok") && deprecatedIn(["ML-DSA-44", "ML-DSA-65"]).length === 0);
check("status: a chain override deprecates one scheme", JSON.stringify(deprecatedIn(["ML-DSA-44", "ML-DSA-65"], { "ML-DSA-44": "test" })) === JSON.stringify([{ scheme: "ML-DSA-44", note: "test" }]));
check("a mistyped word is refused", (() => { try { fromWords(vectors[0]!.words.replace(/^\S+/, "zoo")); return false; } catch { return true; } })());
console.log(`\n${pass} passed, ${fail} failed`);
process.exitCode = fail ? 1 : 0;
