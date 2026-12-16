declare module "virtual:wallet" {
  const artifacts: Record<"v3" | "compact", { abi: unknown[]; bytecode: string }>;
  export default artifacts;
}
