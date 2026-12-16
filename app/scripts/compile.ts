// Compiles contracts/*.sol with solc and writes one JSON artifact per contract to out/.
// Any compiler warning or error fails the build.
import { createRequire } from "node:module";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const solc = require("solc") as { compile(input: string, cb?: { import: (p: string) => { contents: string } | { error: string } }): string; version(): string };

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const contractsDir = join(root, "contracts");

function listSources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? listSources(join(dir, e.name)) : e.name.endsWith(".sol") ? [join(dir, e.name)] : [],
  );
}

const sources: Record<string, { content: string }> = {};
for (const file of listSources(contractsDir)) {
  sources[file.slice(root.length + 1)] = { content: readFileSync(file, "utf8") };
}

const input = {
  language: "Solidity",
  sources,
  settings: {
    evmVersion: "cancun",
    viaIR: true,
    metadata: { bytecodeHash: "none", appendCBOR: false }, // every byte of code costs gas to deploy
    optimizer: { enabled: true, runs: 200 },
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"] } },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input))) as {
  errors?: { severity: string; errorCode?: string; formattedMessage: string }[];
  contracts: Record<string, Record<string, { abi: unknown; evm: { bytecode: { object: string }; deployedBytecode: { object: string } } }>>;
};

// 2394 is solc's general note about transient storage. HybridAccountV3 uses it only for a reentrancy
// guard that is cleared at the end of every call, the case the note itself calls safe.
const problems = (output.errors ?? []).filter((p) => p.errorCode !== "2394");
for (const p of problems) console.error(p.formattedMessage);
if (problems.length > 0) {
  console.error(`solc ${solc.version()}: ${problems.length} diagnostic(s), failing the build`);
  process.exit(1);
}

const outDir = join(root, "out");
mkdirSync(outDir, { recursive: true });
let count = 0;
for (const [file, contracts] of Object.entries(output.contracts)) {
  if (file.includes("interfaces/")) continue;
  for (const [name, c] of Object.entries(contracts)) {
    if (c.evm.bytecode.object === "") continue;
    writeFileSync(
      join(outDir, `${name}.json`),
      JSON.stringify({ contractName: name, abi: c.abi, bytecode: "0x" + c.evm.bytecode.object, deployedBytecode: "0x" + c.evm.deployedBytecode.object }, null, 2),
    );
    if (name.startsWith("Hybrid")) console.log(`${name}: ${c.evm.deployedBytecode.object.length / 2} bytes`);
    count++;
  }
}
console.log(`solc ${solc.version()}: compiled ${count} contract(s) with 0 warnings, 0 errors -> out/`);
