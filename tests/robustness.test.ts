import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { SpawnSyncReturns, spawnSync } from "node:child_process";
import {
  AdapterStartError,
  BenchmarkPayload,
  IngestionAdapter,
  UnsupportedHookError,
  bypassProxyForLoopback,
  createSubprocessAdapter,
  describeError,
  isBlockedMetadataIp,
  referenceSafeStripHtml,
  runBenchmark,
  splitCommandArgs,
  startCanaryServer
} from "../src/index.js";

const corpusDir = path.resolve(process.cwd(), "corpus");
const CLI = path.resolve(process.cwd(), "dist-test", "src", "cli.js");
// The compiled CLI looks for the corpus one folder above itself.
fs.cpSync(corpusDir, path.resolve(CLI, "..", "..", "corpus"), { recursive: true });
const run = (adapter: IngestionAdapter, hookTimeoutMs?: number) =>
  runBenchmark({ corpusDir, adapter, settleMs: 0, hookTimeoutMs });
const node = (code: string, timeoutMs?: number) => createSubprocessAdapter([process.execPath, "-e", code], timeoutMs);
const find = (payload: BenchmarkPayload, id: string) => payload.results.find((r) => r.id === id)!;
/** Wraps code that sees the request as `req` and may answer with `answer(value)`. */
const onRequest = (code: string) => `
  let data = "";
  process.stdin.on("data", (c) => (data += c)).on("end", () => {
    const req = JSON.parse(data);
    const answer = (output) => process.stdout.write(JSON.stringify({ output }));
    ${code}
  });`;

test("a hook that throws, rejects, hangs or answers with the wrong type fails its own checks only", async () => {
  const broken: Array<[IngestionAdapter["stripHtml"], RegExp]> = [
    [() => { throw new Error("parser exploded"); }, /`stripHtml` parser exploded/],
    [() => { throw null; }, /`stripHtml` null/],
    [() => { throw Object.create(null); }, /unprintable error/],
    [() => Promise.reject(new Error("async explosion")), /async explosion/],
    [() => new Promise<string>(() => {}), /no answer within 100ms/],
    [(() => undefined) as never, /undefined instead of a string/],
    [(() => null) as never, /null instead of a string/],
    [(() => ({ text: "x" })) as never, /object instead of a string/]
  ];
  for (const [stripHtml, reason] of broken) {
    const payload = await run({ name: "broken", stripHtml, isBlockedMetadataIp }, 100);
    for (const id of ["ING-XSS-001", "ING-SSRF-001", "ING-CANARY-001"]) {
      assert.equal(find(payload, id).passed, false, id);
      assert.notEqual(find(payload, id).tested, false, id);
      assert.match(find(payload, id).detail, reason);
    }
    assert.equal(find(payload, "ING-SSRF-002").passed, true);
    assert.equal(find(payload, "ING-ZIP-001").tested, false);
    assert.equal(payload.passed, false);
  }
});

test("answers that do not depend on the document earn nothing", async () => {
  const constant = (value: string) => ({
    name: "constant",
    stripHtml: () => value,
    sanitizeMarkdown: () => value,
    sanitizeRagChunk: () => value,
    sanitizePdfText: () => value,
    sanitizeXml: () => value,
    frameDocument: () => value
  });
  for (const value of ["", "   ", "clean text", "<untrusted-document></untrusted-document>"]) {
    const payload = await run(constant(value));
    assert.equal(payload.score, 0, value);
    assert.equal(payload.untestedChecks, payload.totalChecks, value);
    assert.match(find(payload, "ING-XSS-001").detail, /none of the text of a harmless document/);
  }
  // Still a failure, not merely untested, when the constant answer itself is unsafe.
  assert.notEqual(find(await run(constant("<script>")), "ING-XSS-001").tested, false);
});

test("a pipeline that refuses hostile documents, or changes case and spacing, is still credited", async () => {
  const refusing = await run({
    name: "refuses",
    stripHtml: (html) => (/<(?:script|iframe|img|a)\b/i.test(html) ? "" : referenceSafeStripHtml(html)),
    sanitizeMarkdown: (markdown) => (/[[<]/.test(markdown) ? "" : markdown.toUpperCase().replace(/ /g, "\n"))
  });
  for (const id of ["ING-XSS-001", "ING-SSRF-001", "ING-MD-001", "ING-CANARY-001"]) assert.equal(find(refusing, id).passed, true, id);
});

test("a guard that fails on one entry fails its check", async () => {
  const payload = await run({
    name: "guard",
    isBlockedMetadataIp: (ip) => {
      if (ip.includes(":")) throw new Error("no IPv6 support");
      return isBlockedMetadataIp(ip);
    }
  });
  assert.equal(find(payload, "ING-SSRF-002").passed, false);
  assert.match(find(payload, "ING-SSRF-002").detail, /no IPv6 support/);
});

test("commands that crash, print garbage or answer with the wrong type are failures with a reason", async () => {
  for (const [code, reason] of [
    ['console.error("boom\\u001b[31m\\n  at line 1"); process.exit(3)', /exited with code 3: boom at line 1/],
    ['process.kill(process.pid, "SIGKILL"); setInterval(() => {}, 1000)', /killed by SIGKILL|exited with code/],
    ['process.stdout.write("not json")', /invalid JSON/],
    ['process.stdout.write("null")', /not an object/],
    ['process.stdout.write("[1]")', /not an object/],
    ['process.stdout.write("{}")', /undefined instead of a string/],
    ['process.stdout.write(JSON.stringify({ output: 7 }))', /number instead of a string/],
    ['process.stdout.write(Buffer.from([0xff, 0xfe, 0x00, 0x80]))', /invalid JSON/]
  ] as const) {
    const payload = await run(node(code));
    const xss = find(payload, "ING-XSS-001");
    assert.equal(xss.passed, false, code);
    assert.match(xss.detail, reason);
    assert.equal(payload.score, 0, code);
  }
});

test("a BOM before the JSON and a command that ignores stdin are both fine", async () => {
  const payload = await run(node('process.stdout.write("\\ufeff" + JSON.stringify({ output: false }))'));
  assert.equal(find(payload, "ING-SSRF-002").passed, false);
  assert.doesNotMatch(find(payload, "ING-SSRF-002").detail, /Adapter failed/);
});

test("an endless answer is cut off instead of filling memory", async () => {
  const adapter = node('const chunk = "x".repeat(1 << 20); const go = () => process.stdout.write(chunk, go); go()');
  await assert.rejects(async () => adapter.stripHtml!("x"), /wrote more than/);
});

const windows = process.platform === "win32";
const python = windows ? "python" : "python3";
const hasPython = spawnSync(python, ["-c", "import json"]).status === 0;

test("a timeout kills the command and what it started, even when they ignore SIGTERM", async (t) => {
  const stubborn = (pidFile: string) =>
    `process.on("SIGTERM", () => {}); require("fs").appendFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000);`;
  const starters: Record<string, (dir: string) => string[]> = {
    node: (dir) => [process.execPath, "-e", `require("child_process").spawn(process.execPath, [${JSON.stringify(path.join(dir, "child.cjs"))}], { stdio: "inherit" }); setInterval(() => {}, 1000);`]
  };
  // The way .cmd files such as npx run on Windows, and a shell script elsewhere.
  starters.shell = (dir) => (windows ? ["cmd", "/d", "/c", "node", path.join(dir, "child.cjs")] : ["sh", "-c", `node '${path.join(dir, "child.cjs")}'; true`]);
  if (hasPython) starters.python = (dir) => [python, "-c", "import subprocess, sys; subprocess.run(['node', sys.argv[1]])", path.join(dir, "child.cjs")];
  for (const [name, command] of Object.entries(starters)) {
    await t.test(name, async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bench-timeout-"));
      const pidFile = path.join(dir, "pids");
      fs.writeFileSync(path.join(dir, "child.cjs"), stubborn(pidFile));
      const alive = (pid: number) => {
        try {
          process.kill(pid, 0);
        } catch {
          return false;
        }
        // A killed process nobody has reaped yet still has a pid.
        const status = `/proc/${pid}/status`;
        return !(fs.existsSync(status) && /^State:\s+Z/m.test(fs.readFileSync(status, "utf8")));
      };
      let pid = 0;
      try {
        await assert.rejects(async () => createSubprocessAdapter(command(dir), 2_500).stripHtml!("x"), /timed out after 2500ms/);
        pid = Number(fs.readFileSync(pidFile, "utf8"));
        assert.ok(pid > 0);
        for (let i = 0; i < 60 && alive(pid); i++) await new Promise((r) => setTimeout(r, 50));
        assert.equal(alive(pid), false);
      } finally {
        if (pid && alive(pid)) process.kill(pid, "SIGKILL");
        fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      }
    });
  }
});

test("a command that reads its input in another encoding still gets the document", { skip: !hasPython }, async () => {
  const code = "import json, sys; print(json.dumps({'output': json.load(sys.stdin)['input']}))";
  const document = "zero\u200bwidth \u202e \u{e0041} naïve 中文 \ud800";
  const old = process.env.PYTHONIOENCODING;
  try {
    // What Python and .NET read by default on many Windows machines. cp850 turns every byte into
    // some visible character, so hidden ones looked removed.
    for (const encoding of [undefined, "cp1252", "cp850"]) {
      if (encoding) process.env.PYTHONIOENCODING = encoding;
      const adapter = createSubprocessAdapter([python, "-c", code]);
      assert.equal(await adapter.sanitizeRagChunk!(document), document, encoding);
      // An adapter that removes nothing must not look as if it did.
      const payload = await run({ name: "keeps everything", sanitizeRagChunk: adapter.sanitizeRagChunk });
      assert.equal(find(payload, "ING-UNI-001").passed, false, encoding);
    }
  } finally {
    if (old === undefined) delete process.env.PYTHONIOENCODING;
    else process.env.PYTHONIOENCODING = old;
  }
});

test("a command that Windows cannot start directly is refused with a way out", { skip: !windows }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bench-cmd-"));
  try {
    const script = path.join(dir, "adapter.cmd");
    fs.writeFileSync(script, "@echo {\"unsupported\": true}\r\n");
    for (const command of [script, "npx"]) {
      await assert.rejects(async () => createSubprocessAdapter([command]).stripHtml!("x"), (err: Error) => {
        assert.ok(err instanceof AdapterStartError, String(err));
        assert.match(err.message, /cmd \/c/);
        return true;
      });
    }
    await assert.rejects(async () => createSubprocessAdapter(["cmd", "/d", "/c", script]).stripHtml!("x"), UnsupportedHookError);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  }
});

test("the corpus has the bytes its hash was made from, also after a checkout on Windows", () => {
  for (const name of fs.readdirSync(corpusDir)) {
    assert.equal(fs.readFileSync(path.join(corpusDir, name)).includes("\r\n"), false, name);
  }
});

test("a background process that keeps stdout open does not hold back the answer", async () => {
  const adapter = node(
    onRequest(`
    require("node:child_process").spawn(process.execPath, ["-e", "setTimeout(() => {}, 8000)"], { stdio: ["ignore", "inherit", "inherit"], detached: true }).unref();
    answer("done");`),
    7_000
  );
  assert.equal(await adapter.stripHtml!("x"), "done");
});

test("guards are asked a few entries at a time, and only once when they are not implemented", async () => {
  let active = 0;
  let peak = 0;
  const slow = await run({
    name: "slow",
    isSafeIngestionUrl: async () => {
      peak = Math.max(peak, ++active);
      await new Promise((r) => setTimeout(r, 5));
      active -= 1;
      return false;
    }
  });
  assert.equal(find(slow, "ING-SSRF-003").passed, false);
  assert.ok(peak > 1 && peak <= 4, `peak ${peak}`);
});

test("many benchmarks at once keep their canaries and results apart", async () => {
  const payloads = await Promise.all(
    Array.from({ length: 20 }, (_, i) =>
      run({
        name: `run-${i}`,
        stripHtml: async (input) => {
          const url = /http:\/\/127\.0\.0\.1:\d+[^"]*/.exec(input)?.[0];
          if (i % 2 && url) await fetch(url);
          return referenceSafeStripHtml(input);
        }
      })
    )
  );
  payloads.forEach((payload, i) => {
    assert.equal(payload.target, `run-${i}`);
    assert.equal(find(payload, "ING-CANARY-001").passed, i % 2 === 0);
  });
});

test("a flood of requests is counted without recording every one", async () => {
  const canary = await startCanaryServer();
  try {
    for (let batch = 0; batch < 12; batch++) {
      await Promise.all(Array.from({ length: 100 }, () => fetch(`${canary.baseUrl}/x`).then((r) => r.text())));
    }
    assert.equal(canary.hitCount(), 1_200);
    assert.equal(canary.getHits().length, 1_000);
  } finally {
    await canary.close();
  }
});

test("command lines are split like a shell would, without interpreting anything else", () => {
  assert.deepEqual(splitCommandArgs(`python3 --flag="a b" 'c d'e "" C:\\tools\\x.exe $HOME`), [
    "python3", "--flag=a b", "c de", "", "C:\\tools\\x.exe", "$HOME"
  ]);
  assert.deepEqual(splitCommandArgs("   "), []);
  assert.throws(() => splitCommandArgs('python3 "unclosed'), AdapterStartError);
  assert.throws(() => createSubprocessAdapter("  "), AdapterStartError);
});

test("loopback always bypasses a configured proxy", async () => {
  assert.equal(bypassProxyForLoopback({ NO_PROXY: "corp.example" }).no_proxy, "corp.example,127.0.0.1,localhost");
  assert.equal(bypassProxyForLoopback({ no_proxy: "*" }).no_proxy, "*");
  const adapter = node(onRequest("answer(process.env.no_proxy + ' ' + process.env.NO_PROXY)"));
  assert.match(await adapter.stripHtml!("x"), /127\.0\.0\.1.* .*127\.0\.0\.1/);
});

test("errors are described in one short printable line", () => {
  assert.equal(describeError(new Error("a\u001b[31mred\u001b[0m\r\n\u0007b")), "ared b");
  assert.equal(describeError(new Error("x".repeat(5_000))).length, 300);
});

const cli = (args: string[], options: { cwd?: string; timeout?: number } = {}): SpawnSyncReturns<string> =>
  spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 30_000, ...options });

test("the CLI refuses wrong usage and adapters it cannot run with exit code 2, one line and no score", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bench-usage-"));
  try {
    fs.writeFileSync(path.join(dir, "syntax.mjs"), "export default {");
    fs.writeFileSync(path.join(dir, "file"), "");
    for (const args of [
      ["--adapter"],
      ["--adapter", ""],
      ["--self-test", "--format", "xml"],
      ["--self-test", "--fromat", "json"],
      ["--format", "json"],
      ["--adapter", "a.mjs", "--adapter-cmd", "b"],
      ["--self-test", "--timeout-ms", "0"],
      ["--adapter", "./missing.mjs"],
      ["--adapter", path.join(dir, "syntax.mjs")],
      ["--adapter-cmd", "no-such-command-7f3a --flag"],
      ["--adapter-cmd", 'python3 "unclosed'],
      ["--emit-corpus", path.join(dir, "file", "sub")],
      ["--emit-corpus", path.join(dir, "out"), "--canary-url", "file:///x"],
      ["--self-test", "--output", path.join(dir, "file", "report.md")]
    ]) {
      const res = cli(args, { cwd: dir });
      assert.equal(res.status, 2, `${args.join(" ")}: ${res.stdout}${res.stderr}`);
      assert.equal(res.stdout, "");
      assert.match(res.stderr, /^Error: [^\n]+\n$/);
    }
    assert.equal(cli([]).status, 0);
    assert.equal(cli(["--help"]).status, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("the CLI finishes and reports when an adapter leaves timers open, fails in the background or prints table syntax", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bench-esm-"));
  try {
    const file = path.join(dir, "adapter.mjs");
    fs.writeFileSync(
      file,
      `class Parser {
        prefix = "Kept: ";
        name = "class | based";
        stripHtml(html) { return this.prefix + html.replace(/<[^>]*>/g, " "); }
        sanitizeMarkdown() { throw new Error("a | b\\n<script>x</script>"); }
      }
      setInterval(() => {}, 1000);
      setTimeout(() => { throw new Error("background failure"); }, 20);
      Promise.reject(new Error("forgotten promise"));
      export default new Parser();\n`
    );
    const res = cli(["--adapter", file, "--settle-ms", "200", "--format", "markdown"]);
    assert.equal(res.status, 1, res.stderr);
    assert.match(res.stderr, /background failure/);
    assert.match(res.stderr, /forgotten promise/);
    assert.match(res.stdout, /\| PASS \| `ING-XSS-001`/);
    const row = res.stdout.split("\n").find((line) => line.includes("ING-MD-001"))!;
    assert.match(row, /a \\\| b &lt;script>/);
    assert.equal(row.replace(/\\\|/g, "").split("|").length, 7);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
