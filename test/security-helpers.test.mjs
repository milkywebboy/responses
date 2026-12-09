import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { readPrivateEnv, redactSecrets, resolveAgentExecutable } from "../security-helpers.mjs";

async function fixture(callback) {
  const dir = await mkdtemp(path.join(os.tmpdir(), "hiaudit-security-test-"));
  try { return await callback(dir); }
  finally { await rm(dir, { recursive: true, force: true }); }
}

test("private environment files are read and a missing file is optional", () => fixture(async (dir) => {
  const file = path.join(dir, "config");
  assert.equal(await readPrivateEnv(file), "");
  await writeFile(file, "SAMPLE=fixture\n", { mode: 0o600 });
  assert.equal(await readPrivateEnv(file), "SAMPLE=fixture\n");
}));

test("unsafe permissions and symbolic links are rejected", { skip: process.platform === "win32" }, () => fixture(async (dir) => {
  const file = path.join(dir, "config");
  await writeFile(file, "SAMPLE=fixture\n", { mode: 0o600 });
  await chmod(file, 0o644);
  await assert.rejects(readPrivateEnv(file), /chmod 600/);
  await chmod(file, 0o600);
  const link = path.join(dir, "link");
  await symlink(file, link);
  await assert.rejects(readPrivateEnv(link), /symbolic link/);
}));

test("redaction covers escaped secrets, property names and nested values without prototype changes", () => {
  const first = 'synthetic-"secret\\with\ncontrols';
  const second = "other-synthetic-key";
  const report = JSON.parse(JSON.stringify({
    [first]: { nested: [first, `prefix ${second} suffix`, 42, null] },
    harmless: true,
  }));
  const redacted = redactSecrets(report, [first, second]);
  const json = JSON.stringify(redacted);
  const parsed = JSON.parse(json);
  assert.equal(json.includes(first), false);
  assert.equal(json.includes(second), false);
  assert.deepEqual(parsed["[REDACTED]"].nested, ["[REDACTED]", "prefix [REDACTED] suffix", 42, null]);
  assert.equal(parsed.harmless, true);

  const special = JSON.parse('{"__proto__":{"safe":"test"}}');
  const safe = redactSecrets(special, []);
  assert.equal(Object.getPrototypeOf(safe), null);
  assert.equal(JSON.parse(JSON.stringify(safe)).__proto__.safe, "test");
  assert.equal({}.safe, undefined);
});

test("redaction fails rather than silently overwrite colliding property names", () => {
  assert.throws(() => redactSecrets({ secret: "first", "[REDACTED]": "second" }, ["secret"]), /collide/);
});

test("agent discovery rejects directories and non-executable files, then resolves an executable", () => fixture(async (dir) => {
  const name = process.platform === "win32" ? "hiauditagent.exe" : "hiauditagent";
  const candidate = path.join(dir, name);
  await mkdir(candidate);
  assert.equal(await resolveAgentExecutable(name, { cwd: dir, pathEnv: dir }), null);
  await rm(candidate, { recursive: true });
  await writeFile(candidate, "fixture", { mode: 0o600 });
  if (process.platform !== "win32") {
    assert.equal(await resolveAgentExecutable(name, { cwd: dir, pathEnv: dir }), null);
    await chmod(candidate, 0o700);
  }
  const resolved = await resolveAgentExecutable(name, { cwd: dir, pathEnv: dir });
  assert.ok(resolved);
  assert.equal(await resolveAgentExecutable(candidate, { cwd: dir, pathEnv: "" }), resolved);
}));
