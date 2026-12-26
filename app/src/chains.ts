// The chains the app knows. Anything else about them (precompiles, fee limit, vote type) is measured.
export interface ChainInfo { id: number; rpc: string; local?: boolean }
export interface ChainState {
  chainId: number; rpc: string;
  /** Which wallet contract fits here, or null when the wallet cannot run and `reason` says why. */
  kind: "v4" | "v3" | "compact" | null;
  reason: string;
  verifiers: Record<string, `0x${string}`>;
  /** Hash of block 0 when setup-chain last measured the chain. A new one means the chain was reset. */
  genesis?: `0x${string}`;
  /** v3, v4: HybridDeployer, for wallets whose address is known before they exist. */
  deployer?: `0x${string}`;
  /** v3, v4: an ERC-4337 v0.7 EntryPoint on this chain, if setup-chain found or deployed one. */
  entryPoint?: `0x${string}`;
  /** Earlier genesis hashes and when the app first saw the new one, newest first. */
  resets?: { from: `0x${string}`; to: `0x${string}`; seen: string }[];
  /** Schemes the operator marks as no longer advised on this chain, with the reason shown to users. */
  deprecated?: Record<string, string>;
}
/** The chain the page opens on when the address names none. */
export const HOME_CHAIN = 20236;
export const CHAINS: ChainInfo[] = [
  { id: 20236, rpc: "http://127.0.0.1:47101", local: true },
  { id: 20220, rpc: "http://127.0.0.1:44101", local: true },
  { id: 20200, rpc: "http://127.0.0.1:38101", local: true },
  ...Array.from({ length: 11 }, (_, i) => ({ id: 5051 + i, rpc: `https://rpc.xone.sh/${5051 + i}` })),
];
