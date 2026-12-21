declare module "virtual:wallet" {
  const artifacts: Record<"v3" | "compact" | "deployer", { abi: unknown[]; bytecode: string }>;
  export default artifacts;
}
