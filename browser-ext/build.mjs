// Сборка MV3-расширения VaultCore: esbuild бандлит TS в dist/, копирует манифест и popup.
// Совместимо с Chromium (Chrome/Edge/Яндекс/Brave/Opera/Vivaldi) и Firefox (MV3, 121+).
import { build } from "esbuild";
import { cpSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const dist = join(root, "dist");

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });

const common = {
  bundle: true,
  format: "iife",
  target: ["chrome116", "firefox121"],
  sourcemap: false,
  minify: false,
  logLevel: "info",
};

await build({ ...common, entryPoints: [join(root, "src/background.ts")], outfile: join(dist, "background.js") });
await build({ ...common, entryPoints: [join(root, "src/content.ts")], outfile: join(dist, "content.js") });
await build({ ...common, entryPoints: [join(root, "src/webauthn-bridge.ts")], outfile: join(dist, "webauthn-bridge.js") });
await build({ ...common, entryPoints: [join(root, "src/webauthn-page.ts")], outfile: join(dist, "webauthn-page.js") });
await build({ ...common, entryPoints: [join(root, "src/popup.ts")], outfile: join(dist, "popup.js") });

cpSync(join(root, "manifest.json"), join(dist, "manifest.json"));
cpSync(join(root, "popup.html"), join(dist, "popup.html"));
console.log(
  "VaultCore browser-ext: dist/ готов (manifest.json, background.js, content.js, webauthn-bridge.js, webauthn-page.js, popup.js, popup.html)",
);
