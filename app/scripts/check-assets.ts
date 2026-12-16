// Checks how the server sends the page: packed, whole, and not twice. No chain is needed.
// usage: node scripts/check-assets.ts [port]   (run `npm run build` first; starts its own server)
import { spawn } from "node:child_process";
import { readFileSync, utimesSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { brotliDecompressSync, gunzipSync } from "node:zlib";

const port = Number(process.argv[2] ?? 20299);
let bad = 0;
const check = (name: string, ok: boolean, note = ""): void => { if (!ok) bad++; console.log(`[${ok ? "PASS" : "FAIL"}] ${name}${note ? `  ${note}` : ""}`); };
interface Answer { code: number; h: Record<string, string | string[] | undefined>; body: Buffer }
const get = (path: string, headers: Record<string, string> = {}): Promise<Answer> => new Promise((ok, no) => { // raw, so nothing is unpacked for us
  request({ port, path, headers }, (r) => { const p: Buffer[] = []; r.on("data", (c: Buffer) => p.push(c)); r.on("end", () => ok({ code: r.statusCode!, h: r.headers, body: Buffer.concat(p) })); }).on("error", no).end();
});

const server = spawn(process.execPath, ["server/server.ts", String(port)], { stdio: "inherit" });
try {
  for (let i = 0; i < 50; i++) { try { await get("/"); break; } catch { await new Promise((f) => setTimeout(f, 200)); } }
  const file = readFileSync("public/app.js"), plain = await get("/app.js"), b = await get("/app.js", { "accept-encoding": "gzip, deflate, br" }), g = await get("/app.js", { "accept-encoding": "gzip" });
  check("without packing: the same file", plain.code === 200 && !plain.h["content-encoding"] && plain.body.equals(file), `${file.length} bytes`);
  check("brotli: the same file after unpacking", b.h["content-encoding"] === "br" && brotliDecompressSync(b.body).equals(file), `${b.body.length} bytes`);
  check("gzip: the same file after unpacking", g.h["content-encoding"] === "gzip" && gunzipSync(g.body).equals(file), `${g.body.length} bytes`);
  check("at least 3 times smaller", b.body.length * 3 < file.length);
  for (const r of [plain, b, g]) if (Number(r.h["content-length"]) !== r.body.length) check("content-length", false);
  for (const [p, t] of [["/", "text/html"], ["/styles.css", "text/css"], ["/app.js", "text/javascript"], ["/icon.svg", "image/svg"], ["/hanken.woff2", "font/woff2"]] as const) {
    const r = await get(p, { "accept-encoding": "br" });
    check(`${p}: type and safety headers`, r.code === 200 && String(r.h["content-type"]).startsWith(t) && r.h["x-content-type-options"] === "nosniff" && String(r.h["content-security-policy"]).includes("default-src 'self'"));
  }
  check("the font is not packed again", !(await get("/hanken.woff2", { "accept-encoding": "br" })).h["content-encoding"]);
  const tag = String(b.h.etag), again = await get("/app.js", { "if-none-match": tag, "accept-encoding": "br" });
  check("second visit: empty answer", again.code === 304 && again.body.length === 0 && again.h.etag === tag);
  const css = readFileSync("public/styles.css"), t0 = String((await get("/styles.css")).h.etag);
  try {
    writeFileSync("public/styles.css", Buffer.concat([css, Buffer.from("/* new */")]));
    const r = await get("/styles.css", { "if-none-match": t0, "accept-encoding": "br" });
    check("a new version is sent without a restart", r.code === 200 && brotliDecompressSync(r.body).toString().endsWith("/* new */"));
  } finally { writeFileSync("public/styles.css", css); utimesSync("public/styles.css", new Date(), new Date()); }
  check("and the old one after going back", (await get("/styles.css", { "if-none-match": t0 })).code === 304);
  check("missing file", (await get("/nothing.js")).code === 404 && (await get("/../package.json")).code === 404);
  const many = await Promise.all(Array.from({ length: 40 }, () => get("/app.js", { "accept-encoding": "br" })));
  check("40 visitors at once", many.every((r) => r.body.equals(b.body)));
} finally { server.kill(); }
process.exit(bad ? 1 : 0);
