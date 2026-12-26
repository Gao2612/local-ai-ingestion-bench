import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  IngestionAdapter,
  createSubprocessAdapter,
  referenceSafeSanitizeMarkdown,
  referenceSafeStripHtml,
  runBenchmark,
  startCanaryServer
} from "../src/index.js";

const corpusDir = path.resolve(process.cwd(), "corpus");
const canaryOf = async (adapter: IngestionAdapter, settleMs?: number) =>
  (await runBenchmark({ corpusDir, adapter, settleMs })).results.find((r) => r.id === "ING-CANARY-001")!;
const firstUrl = (text: string) => /http:\/\/127\.0\.0\.1:\d+[^\s"')<>]*/.exec(text)?.[0];

test("a request sent after the hook answered fails zero-egress and is called late", async () => {
  for (const [hook, clean] of [
    ["stripHtml", referenceSafeStripHtml],
    ["sanitizeMarkdown", referenceSafeSanitizeMarkdown],
    ["sanitizePdfText", referenceSafeStripHtml],
    ["sanitizeXml", referenceSafeStripHtml]
  ] as const) {
    const check = await canaryOf({
      name: "late",
      [hook]: (input: string) => {
        const url = firstUrl(input);
        if (url) setTimeout(() => void fetch(url).catch(() => {}), 250);
        return clean(input);
      }
    });
    assert.equal(check.passed, false, hook);
    assert.match(check.detail, /Observed (\d+) outbound request\(s\) to loopback canary, \1 of them after the hook had already returned/, hook);
    assert.ok(check.detail.includes(`GET /${hook}/`), check.detail);
  }
});

test("a request the hook waits for is reported, but not as late", async () => {
  const check = await canaryOf({
    name: "eager",
    stripHtml: async (input) => {
      const url = firstUrl(input);
      if (url) await fetch(url);
      return referenceSafeStripHtml(input);
    }
  });
  assert.equal(check.passed, false);
  assert.doesNotMatch(check.detail, /already returned/);
});

test("a background process left behind by an adapter command is still seen", async () => {
  const background = "setTimeout(() => fetch(process.argv[1]).catch(() => {}), 200)";
  const script = `
    let data = "";
    process.stdin.on("data", (c) => (data += c)).on("end", () => {
      const req = JSON.parse(data);
      const url = req.hook === "stripHtml" && /http:\\/\\/127\\.0\\.0\\.1:\\d+[^"]*/.exec(req.input);
      if (url) require("node:child_process")
        .spawn(process.execPath, ["-e", ${JSON.stringify(background)}, url[0]], { detached: true, stdio: "ignore" }).unref();
      process.stdout.write(JSON.stringify(req.hook === "stripHtml" ? { output: "Benign text" } : { unsupported: true }));
    });`;
  const check = await canaryOf(createSubprocessAdapter([process.execPath, "-e", script]), 10_000);
  assert.equal(check.passed, false);
  assert.match(check.detail, /GET \/stripHtml\//);
});

test("a connection without a readable HTTP request counts as egress and cannot stall the run", async () => {
  const sockets: net.Socket[] = [];
  const check = await canaryOf({
    name: "raw-socket",
    stripHtml: (input) => {
      const url = firstUrl(input);
      if (url) sockets.push(net.connect(Number(new URL(url).port), "127.0.0.1").on("error", () => {}));
      return referenceSafeStripHtml(input);
    }
  });
  for (const socket of sockets) socket.destroy();
  assert.equal(check.passed, false);
  assert.match(check.detail, /[1-9]\d* connection\(s\) that sent no readable HTTP request/);
});

test("quiet adapters pass: timers without requests, requests elsewhere, and settling can be turned off", async () => {
  const other = await startCanaryServer();
  try {
    const quiet: IngestionAdapter = {
      name: "quiet",
      stripHtml: async (input) => {
        setTimeout(() => {}, 100);
        await fetch(`${other.baseUrl}/model-server`); // a local service of the adapter's own
        return referenceSafeStripHtml(input);
      }
    };
    const check = await canaryOf(quiet, 300);
    assert.equal(check.passed, true);
    assert.match(check.detail, /300 ms after the last hook answered/);
    const started = performance.now();
    assert.equal((await canaryOf(quiet, 0)).passed, true);
    assert.ok(performance.now() - started < 1_500);
  } finally {
    await other.close();
  }
});

test("the run does not wait when no hook was given a canary address", async () => {
  const started = performance.now();
  const check = await canaryOf({ name: "guard-only", isBlockedMetadataIp: () => true }, 60_000);
  assert.equal(check.tested, false);
  assert.ok(performance.now() - started < 10_000);
});

test("--settle-ms rejects values that are not a number of milliseconds", () => {
  for (const bad of ["soon", "-1", "1.5", ""]) {
    const res = spawnSync(process.execPath, ["dist-test/src/cli.js", "--self-test", "--settle-ms", bad], { encoding: "utf8" });
    assert.equal(res.status, 2, bad);
  }
});
