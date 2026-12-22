// Bundles the page and its signing worker into public/. Needs out/ from `npm run compile`.
import { build, type Plugin } from "esbuild";
import { copyFileSync, mkdirSync, readFileSync, statSync } from "node:fs";

const wallet: Plugin = {
  name: "wallet-artifact",
  setup(b) {
    b.onResolve({ filter: /^virtual:wallet$/ }, () => ({ path: "wallet", namespace: "artifact" }));
    b.onLoad({ filter: /.*/, namespace: "artifact" }, () => {
      const read = (n: string): unknown => {
        const { abi, bytecode } = JSON.parse(readFileSync(`out/${n}.json`, "utf8")) as Record<string, unknown>;
        return { abi, bytecode };
      };
      return { loader: "json", contents: JSON.stringify({ v4: read("HybridAccountV4"), v3: read("HybridAccountV3"), compact: read("HybridAccountCompact"), deployer: read("HybridDeployer") }) };
    });
  },
};

mkdirSync("public", { recursive: true });
await build({
  entryPoints: { app: "web/app.ts", signer: "web/signer.worker.ts" }, outdir: "public", bundle: true, format: "esm", platform: "browser",
  target: "es2022", minify: true, plugins: [wallet], logLevel: "warning",
});
for (const f of ["index.html", "styles.css", "icon.svg"]) copyFileSync(`web/${f}`, `public/${f}`);
copyFileSync("node_modules/@fontsource-variable/hanken-grotesk/files/hanken-grotesk-latin-wght-normal.woff2", "public/hanken.woff2");
console.log(`public/app.js ${(statSync("public/app.js").size / 1024).toFixed(0)} KiB`);
