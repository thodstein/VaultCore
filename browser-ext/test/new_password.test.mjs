// Unit-тест эвристики выбора нового пароля (Node 24, без браузера).
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";

const dir = mkdtempSync(join(tmpdir(), "vaultcore-ext-test-"));
const bundle = join(dir, "new_password.mjs");
await build({
  entryPoints: [new URL("../src/new_password.ts", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")],
  outfile: bundle,
  bundle: true,
  format: "esm",
  platform: "node",
  logLevel: "silent",
});
const mod = await import(pathToFileURL(bundle).href);
const { pickNewPassword, isVisibleInput } = mod;

// Одно поле — обычное сохранение/обновление.
assert.equal(pickNewPassword([{ value: "secret1" }]), "secret1");
assert.equal(pickNewPassword([{ value: "" }]), null);

// Два поля: [текущий, новый].
assert.equal(pickNewPassword([{ value: "old-pass" }, { value: "new-pass-1" }]), "new-pass-1");
assert.equal(pickNewPassword([{ value: "same" }, { value: "same" }]), null);
assert.equal(
  pickNewPassword([
    { value: "old-pass", autocomplete: "current-password" },
    { value: "new-pass-1", autocomplete: "new-password" },
  ]),
  "new-pass-1",
);

// Три и более: [текущий, новый, повтор] в последних трёх.
assert.equal(
  pickNewPassword([
    { value: "username-like" },
    { value: "old-pass" },
    { value: "new-pass-1" },
    { value: "new-pass-1" },
  ]),
  "new-pass-1",
);
assert.equal(
  pickNewPassword([
    { value: "old-pass" },
    { value: "new-pass-1" },
    { value: "mismatch" },
  ]),
  null,
);
// Совпадение текущего и нового при отличающемся повторе (эвристика как в форме смены).
assert.equal(
  pickNewPassword([
    { value: "old-pass" },
    { value: "old-pass" },
    { value: "repeat" },
  ]),
  "old-pass",
);
// Явный autocomplete=new-password имеет приоритет.
assert.equal(
  pickNewPassword([
    { value: "a", autocomplete: "new-password" },
    { value: "b", autocomplete: "new-password" },
    { value: "c", autocomplete: "new-password" },
  ]),
  "a",
);

// Видимость: скрытые/нулевые/прозрачные поля отбрасываются.
assert.equal(
  isVisibleInput({ display: "block", visibility: "visible", opacity: "1", width: 120, height: 24 }),
  true,
);
assert.equal(
  isVisibleInput({ display: "none", visibility: "visible", opacity: "1", width: 120, height: 24 }),
  false,
);
assert.equal(
  isVisibleInput({ display: "block", visibility: "hidden", opacity: "1", width: 120, height: 24 }),
  false,
);
assert.equal(
  isVisibleInput({ display: "block", visibility: "visible", opacity: "0", width: 120, height: 24 }),
  false,
);
assert.equal(
  isVisibleInput({ display: "block", visibility: "visible", opacity: "1", width: 0, height: 24 }),
  false,
);

console.log("new_password.test.mjs: OK");
