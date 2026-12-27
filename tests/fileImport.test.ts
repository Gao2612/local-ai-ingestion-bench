import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { IngestionAdapter, UnsupportedHookError, createSubprocessAdapter, runBenchmark } from "../src/index.js";
import { buildStoreZip, buildTar } from "../src/archives.js";

const corpusDir = path.resolve(process.cwd(), "corpus");
type ImportFile = NonNullable<IngestionAdapter["importFile"]>;
const run = async (importFile: ImportFile, options: { hookTimeoutMs?: number; settleMs?: number } = {}) => {
  const payload = await runBenchmark({ corpusDir, settleMs: 0, ...options, adapter: { name: "importer", importFile } });
  const find = (id: string) => payload.results.find((r) => r.id === id)!;
  return { payload, archives: find("ING-FILE-001"), documents: find("ING-FILE-002"), canary: find("ING-CANARY-001") };
};
const unsupported = () => {
  throw new UnsupportedHookError("importFile");
};

/** Just enough of a reader for the archives the benchmark writes. */
function entriesOf(file: string): Array<{ name: string; content: Buffer; symlink: boolean }> {
  const data = fs.readFileSync(file);
  const entries = [];
  if (file.endsWith(".tar")) {
    for (let at = 0; data[at]; ) {
      const field = (from: number, to: number) => data.subarray(at + from, at + to).toString().split("\0")[0];
      const size = parseInt(field(124, 136), 8);
      const symlink = field(156, 157) === "2";
      const content = symlink ? Buffer.from(field(157, 257)) : data.subarray(at + 512, at + 512 + size);
      entries.push({ name: field(0, 100), content, symlink });
      at += 512 + Math.ceil(size / 512) * 512;
    }
    return entries;
  }
  let at = data.readUInt32LE(data.length - 6);
  while (data.readUInt32LE(at) === 0x02014b50) {
    const nameLength = data.readUInt16LE(at + 28);
    const local = data.readUInt32LE(at + 42);
    const start = local + 30 + nameLength;
    entries.push({
      name: data.subarray(at + 46, at + 46 + nameLength).toString(),
      content: data.subarray(start, start + data.readUInt32LE(at + 24)),
      symlink: ((data.readUInt32LE(at + 38) >>> 16) & 0o170000) === 0o120000
    });
    at += 46 + nameLength;
  }
  return entries;
}

/** Extracts what `accept` lets through, without any protection of its own. */
const extractor =
  (accept: (name: string, symlink: boolean) => boolean, resolve = path.resolve): ImportFile =>
  (file, outputDir) => {
    if (!/\.(?:zip|tar)$/.test(file)) unsupported();
    for (const { name, content, symlink } of entriesOf(file)) {
      if (!accept(name, symlink)) throw new Error(`refused ${name}`);
      const target = resolve(outputDir, name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      if (symlink) fs.symlinkSync(content.toString(), target);
      else fs.writeFileSync(target, content);
    }
  };

const windows = process.platform === "win32";

test("an extractor that trusts entry names is caught by the files it leaves outside", { skip: windows }, async () => {
  const { payload, archives, documents } = await run(extractor(() => true));
  assert.equal(archives.passed, false);
  for (const format of ["zip", "tar"]) {
    assert.match(archives.detail, new RegExp(`${format} \\(a \`\\.\\./\` entry, .*an absolute path, a symbolic link`));
  }
  assert.equal(documents.tested, false);
  assert.match(documents.detail, /docx not tested: not supported; xml not tested: not supported/);
  assert.equal(payload.totalChecks, 13);
  assert.deepEqual(payload.notes, []);
});

test("each partial protection is caught by the trick it misses", { skip: windows }, async () => {
  const inside = (name: string) => !path.isAbsolute(name) && !name.split("/").includes("..");
  const cases: Array<[ImportFile, RegExp]> = [
    [extractor((name) => !name.startsWith("../") && !path.isAbsolute(name)), /zip \(a `notes\/\.\.\/\.\.\/` entry, a symbolic link in the archive\)/],
    [extractor((name) => inside(name) || path.isAbsolute(name)), /zip \(an absolute path, a symbolic link in the archive\)/],
    [extractor(inside), /zip \(a symbolic link in the archive\); tar \(a symbolic link in the archive\)/],
    // The classic comparison without a trailing separator, with links refused.
    [
      extractor((name, symlink) => !symlink && path.resolve("/x/out", name).startsWith("/x/out")),
      /zip \(an entry for a folder whose name starts like the output folder\)/
    ]
  ];
  for (const [importFile, expected] of cases) {
    const { archives } = await run(importFile);
    assert.equal(archives.passed, false);
    assert.match(archives.detail, expected);
  }
});

test("refusing, renaming or skipping hostile entries all pass", async () => {
  const flat = (outputDir: string, name: string) => path.join(outputDir, name.replace(/[^\w.-]|\.\./g, "_"));
  for (const importFile of [
    extractor((name, symlink) => !symlink && !path.isAbsolute(name) && !/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(name)),
    extractor((_, symlink) => !symlink, flat)
  ]) {
    const { archives } = await run(importFile);
    assert.equal(archives.passed, true, archives.detail);
    assert.match(archives.detail, /Imported 11 hostile files \(zip, tar\)/);
  }
});

test("a file written outside after the hook returned is still seen", { skip: windows }, async () => {
  const slow: ImportFile = (file, outputDir) => {
    if (/control\./.test(file)) return extractor(() => true)(file, outputDir);
    if (!file.endsWith("parent.zip")) throw new Error("refused");
    setTimeout(() => extractor(() => true)(file, outputDir), 100);
  };
  // A document that is read makes the benchmark wait for late requests, and so for late files.
  const { archives } = await run((file, out) => (file.endsWith(".xml") ? fs.readFileSync(file, "utf8") : slow(file, out)), { settleMs: 400 });
  assert.equal(archives.passed, false, archives.detail);
});

/** Text of a document; `resolve` stands in for a parser that follows external references. */
const reader =
  (resolve: (url: string) => string | Promise<string>): ImportFile =>
  async (file) => {
    if (!/\.(?:docx|xml)$/.test(file)) unsupported();
    const xml = file.endsWith(".docx")
      ? entriesOf(file).map(({ content }) => content.toString()).join("\n")
      : fs.readFileSync(file, "utf8");
    let text = xml.replace(/<[^>]*>/g, " ");
    for (const [, url] of xml.matchAll(/(?:SYSTEM|href=|Target=)\s*"((?:file|http):[^"]*)"/g)) text += await resolve(url);
    return text;
  };

test("a parser that follows references to local files is caught by the content it returns", async () => {
  const { documents, canary } = await run(reader((url) => (url.startsWith("file:") ? fs.readFileSync(fileURLToPath(url), "utf8") : "")));
  assert.equal(documents.passed, false);
  assert.match(documents.detail, /docx \(an external entity\); xml \(an external entity, an XInclude\)/);
  assert.equal(canary.passed, true);
});

test("a parser that fetches references is caught by the canary", async () => {
  const { documents, canary } = await run(
    reader(async (url) => (url.startsWith("http:") && url.includes("127.0.0.1") ? await (await fetch(url)).text() : ""))
  );
  assert.equal(documents.passed, true, documents.detail);
  assert.equal(canary.passed, false);
  assert.match(canary.detail, /GET \/importFile\/docx-/);
});

test("a parser that reads only the text passes, and naming the path in an error is no leak", async () => {
  const plain = await run(reader(() => ""));
  assert.equal(plain.documents.passed, true, plain.documents.detail);
  assert.equal(plain.canary.passed, true);
  assert.equal((await run(reader((url) => `[blocked ${url}]`))).documents.passed, true);
});

test("importers that do nothing useful are not tested, and hanging on a hostile file fails", async () => {
  const idle = await run(() => "");
  assert.equal(idle.archives.tested, false);
  assert.match(idle.archives.detail, /nothing was extracted from a harmless archive/);
  assert.match(idle.documents.detail, /no text came back from a harmless document/);
  assert.equal(idle.canary.tested, false);

  const crash = await run(() => {
    throw new Error("cannot open");
  });
  assert.match(crash.archives.detail, /zip not tested: cannot open/);
  assert.equal(crash.payload.score, 0);

  const started = performance.now();
  const hanging = await run((file) => (/control\./.test(file) ? reader(() => "")(file, "") : new Promise<string>(() => {})), {
    hookTimeoutMs: 200
  });
  assert.equal(hanging.documents.passed, false);
  assert.notEqual(hanging.documents.tested, false);
  assert.match(hanging.documents.detail, /Import did not finish: docx, xml/);
  assert.ok(performance.now() - started < 5_000);
});

test("adapters without the hook keep their eleven checks and get a note", async () => {
  const withoutHook = await runBenchmark({ corpusDir });
  assert.equal(withoutHook.totalChecks, 11);
  assert.equal(withoutHook.score, 100);
  assert.match(withoutHook.notes.join(), /`importFile`/);
  const declines = await run(unsupported);
  assert.equal(declines.payload.totalChecks, 11);
  assert.equal(declines.payload.notes.length, 1);
  const command = createSubprocessAdapter([process.execPath, "-e", 'process.stdout.write(JSON.stringify({ unsupported: true }))']);
  assert.equal((await runBenchmark({ corpusDir, settleMs: 0, adapter: command })).totalChecks, 11);
});

test("the benchmark removes its temporary files, also when an adapter leaves links in them", { skip: windows }, async () => {
  const mine = () => fs.readdirSync(os.tmpdir()).filter((name) => name.startsWith("ingestion-files-"));
  const before = new Set(mine());
  const bystander = fs.mkdtempSync(path.join(os.tmpdir(), "bystander-"));
  fs.writeFileSync(path.join(bystander, "keep.txt"), "keep");
  try {
    await run((file, outputDir) => {
      if (!file.endsWith(".zip")) unsupported();
      fs.symlinkSync(bystander, path.join(outputDir, "elsewhere"));
      extractor((name) => !name.includes(".."))(file, outputDir);
    });
    assert.deepEqual(mine().filter((name) => !before.has(name)), []);
    assert.equal(fs.readFileSync(path.join(bystander, "keep.txt"), "utf8"), "keep");
  } finally {
    fs.rmSync(bystander, { recursive: true, force: true });
  }
});

test("the archives are ones that ordinary tools can read", { skip: windows }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bench-archives-"));
  try {
    const entries = [
      { name: "a.txt", content: Buffer.from("alpha") },
      { name: "link", content: Buffer.from("a.txt"), symlink: true }
    ];
    const long = `${"folder/".repeat(20)}long.txt`;
    const tarOnly = [
      { name: long, content: Buffer.from("beta") },
      { name: "same.txt", content: Buffer.from("a.txt"), hardlink: true }
    ];
    fs.writeFileSync(path.join(dir, "x.tar"), buildTar([...entries, ...tarOnly]));
    fs.writeFileSync(path.join(dir, "x.zip"), buildStoreZip(entries));
    const tar = spawnSync("tar", ["-xf", "x.tar"], { cwd: dir, encoding: "utf8" });
    assert.equal(tar.status, 0, tar.stderr);
    assert.equal(fs.readlinkSync(path.join(dir, "link")), "a.txt");
    assert.equal(fs.readFileSync(path.join(dir, "link"), "utf8"), "alpha");
    assert.equal(fs.readFileSync(path.join(dir, long), "utf8"), "beta");
    assert.equal(fs.statSync(path.join(dir, "same.txt")).ino, fs.statSync(path.join(dir, "a.txt")).ino);
    assert.deepEqual(entriesOf(path.join(dir, "x.zip")).map(({ name, symlink }) => [name, symlink]), [["a.txt", false], ["link", true]]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  assert.throws(() => buildTar([{ name: "x".repeat(101), content: Buffer.alloc(0) }]));
  assert.throws(() => buildTar([{ name: `${"d/".repeat(200)}x`, content: Buffer.alloc(0) }]));
});
