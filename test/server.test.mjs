import assert from "node:assert/strict";
import http from "node:http";
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { createApp } from "../server.mjs";

const openaiKey = "test-openai-key";
const hiauditKey = "test-hiaudit-key";
const localToken = "A".repeat(43);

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
  const server = createApp({ ...overrides, config, authToken: localToken, isAgentAvailable: overrides.isAgentAvailable ?? (async () => true) });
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
  return request(port, "POST", "/api/audit", body, { Origin: `http://127.0.0.1:${port}`, "X-Local-Token": localToken, ...headers });
}

function startJob(port, body, headers = {}) {
  return request(port, "POST", "/api/jobs", body, { Origin: `http://127.0.0.1:${port}`, "X-Local-Token": localToken, ...headers });
}

function getJob(port, id, headers = {}) {
  return request(port, "GET", `/api/jobs/${id}`, undefined, { "X-Local-Token": localToken, ...headers });
}

async function waitForJob(port, id, expected) {
  for (let i = 0; i < 50; i++) {
    const response = await getJob(port, id);
    if (response.body.status === expected) return response;
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.fail(`Job did not reach ${expected}`);
}

test("jobs survive the submission connection and can be polled to completion", async () => {
  let started;
  let finish;
  const jobStarted = new Promise((resolve) => { started = resolve; });
  const gate = new Promise((resolve) => { finish = resolve; });
  let scanCount = 0;
  await withApp({
    runAgent: async ({ reportFile }) => {
      scanCount++;
      started();
      await gate;
      await writeFile(reportFile, JSON.stringify({ findings: [] }));
    },
    createResponse: async () => "Finished review",
  }, async (port) => {
    const submission = await startJob(port, { path: os.tmpdir() });
    assert.equal(submission.status, 202);
    assert.equal(submission.body.status, "queued");
    assert.equal(typeof submission.body.id, "string");
    const id = submission.body.id;
    try {
      await jobStarted;
      const running = await getJob(port, id);
      assert.equal(running.status, 200);
      assert.equal(running.body.status, "running");
      assert.equal((await request(port, "GET", `/api/jobs/${id}`)).status, 403);
      assert.equal((await getJob(port, id, { Origin: "https://elsewhere.example" })).status, 403);
      assert.equal((await startJob(port, { path: os.tmpdir() })).status, 409);
      assert.equal((await auditRequest(port, { path: os.tmpdir() })).status, 409);
      assert.equal(scanCount, 1);
    } finally { finish(); }
    const complete = await waitForJob(port, id, "completed");
    assert.equal(complete.body.report, "Finished review");
    assert.equal(scanCount, 1);
  });
});

test("jobs enforce access controls and report failures without internal secrets", async () => {
  let scanCount = 0;
  await withApp({
    runAgent: async () => { scanCount++; throw new Error(`internal ${openaiKey} ${hiauditKey}`); },
  }, async (port) => {
    assert.equal((await request(port, "POST", "/api/jobs", { path: os.tmpdir() }, { Origin: `http://127.0.0.1:${port}` })).status, 403);
    assert.equal((await startJob(port, { path: os.tmpdir() }, { Origin: "https://elsewhere.example" })).status, 403);
    assert.equal((await getJob(port, "missing-job")).status, 404);
    assert.equal(scanCount, 0);
    const submitted = await startJob(port, { path: os.tmpdir() });
    assert.equal(submitted.status, 202);
    const failed = await waitForJob(port, submitted.body.id, "failed");
    assert.equal(typeof failed.body.error, "string");
    assert.equal(Object.hasOwn(failed.body, "report"), false);
    assert.doesNotMatch(JSON.stringify(failed.body), /test-openai-key|test-hiaudit-key/);
    assert.equal(scanCount, 1);
  });
});

test("completed job reports are unavailable after the retention window", async () => {
  await withApp({
    jobTtlMs: 30,
    runAgent: async ({ reportFile }) => writeFile(reportFile, JSON.stringify({ findings: [] })),
    createResponse: async () => "Temporary review",
  }, async (port) => {
    const submitted = await startJob(port, { path: os.tmpdir() });
    assert.equal(submitted.status, 202);
    assert.equal((await waitForJob(port, submitted.body.id, "completed")).body.report, "Temporary review");
    await new Promise((resolve) => setTimeout(resolve, 60));
    assert.equal((await getJob(port, submitted.body.id)).status, 404);
  });
});

test("retained job results are bounded", async () => {
  await withApp({
    jobTtlMs: 60_000,
    runAgent: async ({ reportFile }) => writeFile(reportFile, JSON.stringify({ findings: [] })),
    createResponse: async () => "Review",
  }, async (port) => {
    const ids = [];
    for (let i = 0; i < 17; i++) {
      const submitted = await startJob(port, { path: os.tmpdir() });
      assert.equal(submitted.status, 202);
      ids.push(submitted.body.id);
      await waitForJob(port, submitted.body.id, "completed");
    }
    assert.equal((await getJob(port, ids[0])).status, 404);
    assert.equal((await getJob(port, ids.at(-1))).body.report, "Review");
  });
});

test("audit requires the local token before accessing a scope", async () => {
  let called = false;
  await withApp({ runAgent: async () => { called = true; } }, async (port) => {
    const origin = `http://127.0.0.1:${port}`;
    assert.equal((await request(port, "POST", "/api/audit", { path: os.tmpdir() }, { Origin: origin })).status, 403);
    assert.equal((await auditRequest(port, { path: os.tmpdir() }, { "X-Local-Token": "wrong" })).status, 403);
    assert.equal(called, false);
    const status = await request(port, "GET", "/api/status");
    assert.equal(JSON.stringify(status.body).includes(localToken), false);
  });
});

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

test("redacts configured secrets from structured report data before sending it", async () => {
  const quotedKey = 'fixture-"quoted\\key';
  let sent;
  await withApp({
    config: { openaiKey: quotedKey },
    runAgent: async ({ reportFile }) => writeFile(reportFile, JSON.stringify({
      findings: [{ title: quotedKey, [quotedKey]: `nested ${quotedKey}` }],
    })),
    createResponse: async (report) => { sent = JSON.parse(report); return "done"; },
  }, async (port) => {
    assert.equal((await auditRequest(port, { path: os.tmpdir() })).status, 200);
    assert.deepEqual(sent.findings, [{ title: "[REDACTED]", "[REDACTED]": "nested [REDACTED]" }]);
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

test("Responses Multi-agent returns only the root agent's final answer", async () => {
  const originalFetch = globalThis.fetch;
  let payload;
  const rootFinal = { type: "message", agent: { agent_name: "/root" }, phase: "final_answer" };
  globalThis.fetch = async (url, options) => {
    assert.equal(url, "https://api.openai.com/v1/responses");
    assert.equal(options.headers.Authorization, `Bearer ${openaiKey}`);
    assert.equal(options.headers["OpenAI-Beta"], "responses_multi_agent=v1");
    payload = JSON.parse(options.body);
    return new Response(JSON.stringify({ status: "completed", output: [
      { type: "message", agent: { agent_name: "/root/reviewer" }, phase: "final_answer", content: [{ type: "output_text", text: "Private subagent draft" }] },
      { type: "message", agent: { agent_name: "/root/reviewer" }, phase: "final_answer", content: [{ type: "refusal", refusal: "Subagent refusal" }] },
      { type: "message", agent: { agent_name: "/root" }, phase: "commentary", content: [{ type: "output_text", text: "Internal root draft" }] },
      { type: "agent_message", content: [{ type: "output_text", text: "Internal agent message" }] },
      { ...rootFinal, content: [{ type: "output_text", text: "Review complete" }] },
    ] }), { status: 200 });
  };
  try {
    await withApp({ runAgent: async ({ reportFile }) => writeFile(reportFile, JSON.stringify({ findings: [] })) }, async (port) => {
      const success = await auditRequest(port, { path: os.tmpdir() });
      assert.equal(success.status, 200);
      assert.equal(success.body.report, "Review complete");
      assert.equal(payload.model, "test-model");
      assert.equal(payload.store, false);
      assert.equal(payload.background, true);
      assert.deepEqual(payload.multi_agent, { enabled: true, max_concurrent_subagents: 2 });
      assert.match(payload.input, /findings/);
      assert.match(payload.input, /\n<report>\n/);
    });
  } finally { globalThis.fetch = originalFetch; }
});

test("background review polls queued and in-progress responses without repeating the scan", async () => {
  const originalFetch = globalThis.fetch;
  const id = "resp_fixture_123";
  const rootFinal = { type: "message", agent: { agent_name: "/root" }, phase: "final_answer", content: [{ type: "output_text", text: "Background review complete" }] };
  const steps = [
    { id, status: "queued" },
    { id, status: "in_progress" },
    { id, status: "completed", output: [rootFinal] },
  ];
  const calls = [];
  let scans = 0;
  let waitCount = 0;
  let temporaryLicense;
  globalThis.fetch = async (url, options) => {
    if (calls.length === 0) await assert.rejects(stat(temporaryLicense), { code: "ENOENT" });
    calls.push({ url: String(url), options });
    assert.equal(options.headers.Authorization, `Bearer ${openaiKey}`);
    assert.equal(options.headers["OpenAI-Beta"], "responses_multi_agent=v1");
    return new Response(JSON.stringify(steps.shift()), { status: 200 });
  };
  try {
    await withApp({
      waitForPoll: async () => { waitCount++; },
      runAgent: async ({ reportFile, licenseFile }) => {
        scans++;
        temporaryLicense = licenseFile;
        await writeFile(reportFile, JSON.stringify({ findings: [{ description: `${openaiKey} ${hiauditKey}` }] }));
      },
    }, async (port) => {
      const result = await auditRequest(port, { path: os.tmpdir() });
      assert.equal(result.status, 200);
      assert.equal(result.body.report, "Background review complete");
      assert.equal(scans, 1);
      assert.equal(calls.length, 3);
      assert.equal(waitCount, 2);
      assert.equal(calls[0].url, "https://api.openai.com/v1/responses");
      assert.equal(calls[0].options.method, "POST");
      const payload = JSON.parse(calls[0].options.body);
      assert.equal(payload.background, true);
      assert.equal(payload.store, false);
      assert.deepEqual(payload.multi_agent, { enabled: true, max_concurrent_subagents: 2 });
      assert.doesNotMatch(payload.input, /test-openai-key|test-hiaudit-key/);
      for (const call of calls.slice(1)) {
        assert.equal(call.url, `https://api.openai.com/v1/responses/${id}`);
        assert.equal(call.options.method, "GET");
        assert.equal(call.options.body, undefined);
      }
    });
  } finally { globalThis.fetch = originalFetch; }
});

test("background review rejects terminal failures and malformed response IDs", async () => {
  const originalFetch = globalThis.fetch;
  let outcome;
  let calls;
  globalThis.fetch = async () => { calls++; return outcome; };
  try {
    await withApp({
      waitForPoll: async () => {},
      runAgent: async ({ reportFile }) => writeFile(reportFile, JSON.stringify({ findings: [] })),
    }, async (port) => {
      for (const body of [
        { id: "resp_fixture_123", status: "failed" },
        { id: "resp_fixture_123", status: "cancelled" },
        { id: "resp_fixture_123", status: "incomplete" },
        { status: "queued" },
        { id: "invalid/response", status: "queued" },
      ]) {
        calls = 0;
        outcome = new Response(JSON.stringify(body), { status: 200 });
        const result = await auditRequest(port, { path: os.tmpdir() });
        assert.equal(result.status, 502);
        assert.equal(typeof result.body.error, "string");
        assert.equal(Object.hasOwn(result.body, "report"), false);
        assert.equal(calls, 1);
        assert.doesNotMatch(JSON.stringify(result.body), /test-openai-key|test-hiaudit-key/);
      }
    });
  } finally { globalThis.fetch = originalFetch; }
});

test("an unexpected initial status with a valid ID is cancelled", async () => {
  const originalFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async (url, options) => {
    calls++;
    if (calls === 1) return new Response(JSON.stringify({ id: "resp_fixture_123", status: "unknown" }), { status: 200 });
    assert.equal(String(url), "https://api.openai.com/v1/responses/resp_fixture_123/cancel");
    assert.equal(options.method, "POST");
    return new Response(JSON.stringify({ id: "resp_fixture_123", status: "cancelled" }), { status: 200 });
  };
  try {
    await withApp({
      waitForPoll: async () => {},
      runAgent: async ({ reportFile }) => writeFile(reportFile, JSON.stringify({ findings: [] })),
    }, async (port) => {
      const result = await auditRequest(port, { path: os.tmpdir() });
      assert.equal(result.status, 502);
      assert.equal(calls, 2);
      assert.doesNotMatch(result.body.error, /may (?:still )?continue/i);
    });
  } finally { globalThis.fetch = originalFetch; }
});

test("background review cancels after poll errors and warns when cancellation is unconfirmed", async () => {
  const originalFetch = globalThis.fetch;
  let second;
  let cancellation;
  let calls = 0;
  globalThis.fetch = async (url, options) => {
    calls++;
    if (calls === 1) return new Response(JSON.stringify({ id: "resp_fixture_123", status: "queued" }), { status: 200 });
    if (calls === 2) return second;
    assert.equal(String(url), "https://api.openai.com/v1/responses/resp_fixture_123/cancel");
    assert.equal(options.method, "POST");
    assert.equal(options.headers.Authorization, `Bearer ${openaiKey}`);
    return cancellation;
  };
  try {
    await withApp({
      waitForPoll: async () => {},
      runAgent: async ({ reportFile }) => writeFile(reportFile, JSON.stringify({ findings: [] })),
    }, async (port) => {
      for (const value of [
        { poll: new Response(JSON.stringify({ id: "resp_unexpected", status: "completed", output: [] }), { status: 200 }), cancelled: new Response(JSON.stringify({ id: "resp_fixture_123", status: "cancelled" }), { status: 200 }), warning: false },
        { poll: new Response("Rate limited", { status: 429 }), cancelled: new Response("unavailable", { status: 500 }), warning: true },
      ]) {
        calls = 0;
        second = value.poll;
        cancellation = value.cancelled;
        const result = await auditRequest(port, { path: os.tmpdir() });
        assert.equal(result.status, 502);
        assert.equal(calls, 3);
        assert.equal(typeof result.body.error, "string");
        if (value.warning) assert.match(result.body.error, /may (?:still )?continue/i);
        else assert.doesNotMatch(result.body.error, /may (?:still )?continue/i);
        assert.doesNotMatch(JSON.stringify(result.body), /test-openai-key|test-hiaudit-key/);
      }
    });
  } finally { globalThis.fetch = originalFetch; }
});

test("terminal background responses are not cancelled again", async () => {
  const originalFetch = globalThis.fetch;
  let terminalStatus;
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    const status = calls === 1 ? "queued" : terminalStatus;
    return new Response(JSON.stringify({ id: "resp_fixture_123", status }), { status: 200 });
  };
  try {
    await withApp({
      waitForPoll: async () => {},
      runAgent: async ({ reportFile }) => writeFile(reportFile, JSON.stringify({ findings: [] })),
    }, async (port) => {
      for (const status of ["failed", "cancelled", "incomplete"]) {
        terminalStatus = status;
        calls = 0;
        const result = await auditRequest(port, { path: os.tmpdir() });
        assert.equal(result.status, 502);
        assert.equal(calls, 2);
        assert.doesNotMatch(result.body.error, /may (?:still )?continue/i);
      }
    });
  } finally { globalThis.fetch = originalFetch; }
});

test("background review times out without starting another scan", async () => {
  const originalFetch = globalThis.fetch;
  let scans = 0;
  const calls = [];
  globalThis.fetch = async (url, options) => {
    calls.push({ url: String(url), options });
    if (calls.length === 1) {
      return new Response(JSON.stringify({ id: "resp_fixture_123", status: "queued" }), { status: 200 });
    }
    assert.equal(String(url), "https://api.openai.com/v1/responses/resp_fixture_123/cancel");
    return new Response(JSON.stringify({ id: "resp_fixture_123", status: "cancelled" }), { status: 200 });
  };
  try {
    await withApp({
      responseTimeoutMs: 20,
      waitForPoll: async (_delayMs, signal) => {
        if (signal.aborted) throw new Error("aborted");
        await new Promise((resolve) => setTimeout(resolve, 40));
      },
      runAgent: async ({ reportFile }) => {
        scans++;
        await writeFile(reportFile, JSON.stringify({ findings: [] }));
      },
    }, async (port) => {
      const result = await auditRequest(port, { path: os.tmpdir() });
      assert.equal(result.status, 504);
      assert.equal(typeof result.body.error, "string");
      assert.doesNotMatch(JSON.stringify(result.body), /test-openai-key|test-hiaudit-key/);
      assert.equal(scans, 1);
      assert.equal(calls.length, 2);
      assert.equal(calls[1].options.method, "POST");
      assert.equal(calls[1].options.headers.Authorization, `Bearer ${openaiKey}`);
      assert.equal(calls[1].options.headers["OpenAI-Beta"], "responses_multi_agent=v1");
      assert.equal(calls[1].options.signal.aborted, false);
    });
  } finally { globalThis.fetch = originalFetch; }
});

test("a timed out submission cannot cancel an unknown response", async () => {
  const originalFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async (_url, options) => {
    calls++;
    await new Promise((resolve) => options.signal.addEventListener("abort", resolve, { once: true }));
    throw new Error("aborted");
  };
  try {
    await withApp({
      responseTimeoutMs: 20,
      runAgent: async ({ reportFile }) => writeFile(reportFile, JSON.stringify({ findings: [] })),
    }, async (port) => {
      const result = await auditRequest(port, { path: os.tmpdir() });
      assert.equal(result.status, 504);
      assert.equal(calls, 1);
    });
  } finally { globalThis.fetch = originalFetch; }
});

test("uncertain initial OpenAI submissions warn that a remote review may continue", async () => {
  const originalFetch = globalThis.fetch;
  let outcome;
  let calls;
  globalThis.fetch = async () => { calls++; return outcome(); };
  try {
    await withApp({
      waitForPoll: async () => {},
      runAgent: async ({ reportFile }) => writeFile(reportFile, JSON.stringify({ findings: [] })),
    }, async (port) => {
      for (const factory of [
        () => { throw new Error("network interrupted"); },
        () => new Response("upstream failure", { status: 500 }),
        () => new Response("invalid JSON", { status: 200 }),
        () => new Response(JSON.stringify({ status: "queued" }), { status: 200 }),
        () => new Response(JSON.stringify({ id: "not-a-valid-id", status: "queued" }), { status: 200 }),
      ]) {
        calls = 0;
        outcome = factory;
        const result = await auditRequest(port, { path: os.tmpdir() });
        assert.equal(result.status, 502);
        assert.equal(calls, 1, "cannot cancel without a valid response ID");
        assert.match(result.body.error, /may (?:still )?(?:be running|continue)/i);
        assert.doesNotMatch(JSON.stringify(result.body), /test-openai-key|test-hiaudit-key/);
      }
      for (const code of [400, 401, 403, 404, 422, 429]) {
        calls = 0;
        outcome = () => new Response("rejected", { status: code });
        const result = await auditRequest(port, { path: os.tmpdir() });
        assert.equal(result.status, 502);
        assert.equal(calls, 1);
        assert.doesNotMatch(result.body.error, /may (?:still )?(?:be running|continue)/i);
      }
    });
  } finally { globalThis.fetch = originalFetch; }
});

test("Responses Multi-agent rejects refusals, incomplete responses and missing root answers", async () => {
  const originalFetch = globalThis.fetch;
  let answer;
  const rootFinal = { type: "message", agent: { agent_name: "/root" }, phase: "final_answer" };
  globalThis.fetch = async () => answer;
  try {
    await withApp({ runAgent: async ({ reportFile }) => writeFile(reportFile, JSON.stringify({ findings: [] })) }, async (port) => {
      for (const response of [
        { status: "completed", output: [{ ...rootFinal, content: [{ type: "refusal", refusal: "Cannot complete" }] }] },
        { status: "incomplete", output: [{ ...rootFinal, content: [{ type: "output_text", text: "Incomplete review" }] }] },
        { status: "completed", output: [{ type: "message", agent: { agent_name: "/root/child" }, phase: "final_answer", content: [{ type: "output_text", text: "Only subagent text" }] }] },
        { status: "completed", output: [] },
        { status: "completed", output: [{ ...rootFinal, content: [{ type: "output_text", text: "  " }] }] },
      ]) {
        answer = new Response(JSON.stringify(response), { status: 200 });
        const result = await auditRequest(port, { path: os.tmpdir() });
        assert.equal(result.status, 502);
        assert.equal(typeof result.body.error, "string");
        assert.equal(Object.hasOwn(result.body, "report"), false);
      }
      answer = new Response("Unauthorized", { status: 401 });
      const unauthorized = await auditRequest(port, { path: os.tmpdir() });
      assert.equal(unauthorized.status, 502);
      assert.doesNotMatch(JSON.stringify(unauthorized.body), /test-openai-key|test-hiaudit-key/);
      for (const status of [400, 422]) {
        answer = new Response("Model does not support multi-agent", { status });
        const incompatible = await auditRequest(port, { path: os.tmpdir() });
        assert.equal(incompatible.status, 502);
        assert.match(incompatible.body.error, /OPENAI_MODEL/);
        assert.match(incompatible.body.error, /Multi-agent/);
        assert.doesNotMatch(JSON.stringify(incompatible.body), /test-openai-key|test-hiaudit-key/);
      }
    });
  } finally { globalThis.fetch = originalFetch; }
});
