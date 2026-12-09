import assert from "node:assert/strict";
import http from "node:http";
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { createApp } from "../server.mjs";

const openaiKey = "test-openai-key";
const hiauditKey = "test-hiaudit-key";

async function freePort() {
  const socket = http.createServer();
  await new Promise((resolve, reject) => socket.once("error", reject).listen(0, "127.0.0.1", resolve));
  const port = socket.address().port;
  await new Promise((resolve, reject) => socket.close((error) => error ? reject(error) : resolve()));
  return port;
}

async function withApp(overrides, fn) {
  const port = await freePort();
  const config = { openaiKey, hiauditKey, agent: "mock-agent", model: "test-model", port, ...overrides.config };
  const server = createApp({ ...overrides, config, isAgentAvailable: overrides.isAgentAvailable ?? (async () => true) });
  await new Promise((resolve, reject) => server.once("error", reject).listen(port, "127.0.0.1", resolve));
  try { return await fn(port); }
  finally { await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve())); }
}

function request(port, method, url, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const encoded = body === undefined ? undefined : JSON.stringify(body);
    const req = http.request({
      hostname: "127.0.0.1", port, method, path: url,
      headers: { ...(encoded === undefined ? {} : { "Content-Type": "application/json" }), ...headers },
    }, (res) => {
      let data = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => { data += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: JSON.parse(data) }));
    });
    req.on("error", reject);
    req.end(encoded);
  });
}

function auditRequest(port, body, headers = {}) {
  return request(port, "POST", "/api/audit", body, { Origin: `http://127.0.0.1:${port}`, ...headers });
}

test("audit hands the scoped report to Responses and removes its private temporary credentials", async () => {
  let temporaryLicense;
  let receivedReport;
  await withApp({
    runAgent: async ({ scope, reportFile, licenseFile }) => {
      assert.equal(scope, await import("node:fs/promises").then((fs) => fs.realpath(os.tmpdir())));
      temporaryLicense = licenseFile;
      assert.equal(await readFile(licenseFile, "utf8"), hiauditKey);
      if (process.platform !== "win32") assert.equal((await stat(licenseFile)).mode & 0o777, 0o600);
      await writeFile(reportFile, JSON.stringify({ findings: [{ title: "Example", description: `${openaiKey} ${hiauditKey}` }] }));
    },
    createResponse: async (report) => { receivedReport = report; return "Review complete"; },
  }, async (port) => {
    const status = await request(port, "GET", "/api/status");
    assert.deepEqual(status.body, { ready: true, hiaudit: true, openai: true, agent: true });
    assert.equal(JSON.stringify(status.body).includes(openaiKey), false);
    const result = await auditRequest(port, { path: os.tmpdir() });
    assert.equal(result.status, 200);
    assert.deepEqual(result.body, { report: "Review complete" });
    assert.equal(receivedReport.includes(openaiKey), false);
    assert.equal(receivedReport.includes(hiauditKey), false);
    assert.equal(JSON.parse(receivedReport).findings[0].title, "Example");
    await assert.rejects(stat(temporaryLicense), { code: "ENOENT" });
  });
});

test("requests require a same-origin caller, an absolute path, and both API keys", async () => {
  let called = false;
  await withApp({ runAgent: async () => { called = true; } }, async (port) => {
    assert.equal((await auditRequest(port, { path: os.tmpdir() }, { Origin: "https://outside.example" })).status, 403);
    assert.equal((await auditRequest(port, { path: "relative/path" })).status, 400);
    assert.equal((await auditRequest(port, { path: "/a/path/that/does/not/exist" })).status, 400);
    assert.equal(called, false);
  });
  await withApp({ config: { hiauditKey: "" }, runAgent: async () => { called = true; } }, async (port) => {
    assert.equal((await auditRequest(port, { path: os.tmpdir() })).status, 400);
    assert.equal(called, false);
  });
});

test("runs the agent executable without passing keys on the command line", { skip: process.platform === "win32" }, async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "hiaudit-fake-agent-"));
  const executable = path.join(directory, "agent");
  await writeFile(executable, `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
if (args[0] !== 'scan' || args[2] !== '--output' || args.length !== 4) process.exit(1);
if (args.some((arg) => arg.includes('test-openai-key') || arg.includes('test-hiaudit-key'))) process.exit(2);
if (process.env.OPENAI_API_KEY || process.env.HIAUDIT_API_KEY) process.exit(3);
if (fs.readFileSync(process.env.HIAUDIT_LICENSE_PATH, 'utf8') !== 'test-hiaudit-key') process.exit(4);
fs.writeFileSync(args[3], JSON.stringify({ findings: [{ title: 'child process completed' }] }));
`);
  await chmod(executable, 0o700);
  try {
    await withApp({ config: { agent: executable }, createResponse: async (report) => JSON.parse(report).findings[0].title }, async (port) => {
      const result = await auditRequest(port, { path: directory });
      assert.equal(result.status, 200);
      assert.equal(result.body.report, "child process completed");
    });
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test("invalid agent output does not reach OpenAI and temporary credentials are removed", async () => {
  let temporaryLicense;
  let reviewCalled = false;
  await withApp({
    runAgent: async ({ reportFile, licenseFile }) => { temporaryLicense = licenseFile; await writeFile(reportFile, "not JSON"); },
    createResponse: async () => { reviewCalled = true; return "unexpected"; },
  }, async (port) => {
    const result = await auditRequest(port, { path: os.tmpdir() });
    assert.equal(result.status, 502);
    assert.equal(reviewCalled, false);
    await assert.rejects(stat(temporaryLicense), { code: "ENOENT" });
  });
});

test("only one audit can run at a time", async () => {
  let markStarted;
  let releaseAgent;
  const started = new Promise((resolve) => { markStarted = resolve; });
  const release = new Promise((resolve) => { releaseAgent = resolve; });
  await withApp({
    runAgent: async ({ reportFile }) => { markStarted(); await release; await writeFile(reportFile, JSON.stringify({ findings: [] })); },
    createResponse: async () => "done",
  }, async (port) => {
    const first = auditRequest(port, { path: os.tmpdir() });
    await started;
    try { assert.equal((await auditRequest(port, { path: os.tmpdir() })).status, 409); }
    finally { releaseAgent(); }
    assert.equal((await first).status, 200);
  });
});

test("Responses requests send the report with storage disabled and handle success and refusal", async () => {
  const originalFetch = globalThis.fetch;
  let payload;
  let refuse = false;
  globalThis.fetch = async (url, options) => {
    assert.equal(url, "https://api.openai.com/v1/responses");
    assert.equal(options.headers.Authorization, `Bearer ${openaiKey}`);
    payload = JSON.parse(options.body);
    const content = refuse ? { type: "refusal", refusal: "Cannot complete" } : { type: "output_text", text: "Review complete" };
    return new Response(JSON.stringify({ status: "completed", output: [{ type: "message", content: [content] }] }), { status: 200 });
  };
  try {
    await withApp({ runAgent: async ({ reportFile }) => writeFile(reportFile, JSON.stringify({ findings: [] })) }, async (port) => {
      const success = await auditRequest(port, { path: os.tmpdir() });
      assert.equal(success.status, 200);
      assert.equal(success.body.report, "Review complete");
      assert.equal(payload.model, "test-model");
      assert.equal(payload.store, false);
      assert.match(payload.input, /findings/);
      refuse = true;
      assert.equal((await auditRequest(port, { path: os.tmpdir() })).status, 502);
    });
  } finally { globalThis.fetch = originalFetch; }
});
