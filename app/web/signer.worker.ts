// Post-quantum key generation and signing, off the page's main thread.
import { SCHEMES, type SchemeName } from "../src/schemes.ts";

export interface Job { id: number; scheme: SchemeName; seed: Uint8Array; msg?: Uint8Array }
export interface Done { id: number; publicKey?: Uint8Array; sig?: Uint8Array; error?: string }

const cache = new Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>();
self.onmessage = (e: MessageEvent<Job>) => {
  const { id, scheme, seed, msg } = e.data;
  try {
    const tag = scheme + seed.join();
    const keys = cache.get(tag) ?? SCHEMES[scheme].impl.keygen(seed);
    cache.set(tag, keys);
    self.postMessage({ id, publicKey: keys.publicKey, ...(msg ? { sig: SCHEMES[scheme].impl.sign(msg, keys.secretKey) } : {}) } satisfies Done);
  } catch (err) {
    self.postMessage({ id, error: err instanceof Error ? err.message : String(err) } satisfies Done);
  }
};
