// The chains the app knows. Anything else about them (precompiles, fee limit, vote type) is measured.
export interface ChainInfo { id: number; rpc: string; local?: boolean }
export interface ChainState {
  chainId: number; rpc: string;
  /** Which wallet contract fits here, or null when the wallet cannot run and `reason` says why. */
  kind: "v3" | "compact" | null;
  reason: string;
  verifiers: Record<string, `0x${string}`>;
}
export const CHAINS: ChainInfo[] = [
  { id: 20220, rpc: "http://127.0.0.1:44101", local: true },
  { id: 20200, rpc: "http://127.0.0.1:38101", local: true },
  ...Array.from({ length: 11 }, (_, i) => ({ id: 5051 + i, rpc: `https://rpc.xone.sh/${5051 + i}` })),
];
