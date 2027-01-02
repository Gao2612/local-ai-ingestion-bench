import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { constants, gunzipSync, inflateRawSync } from "node:zlib";
import { IngestionAdapter, OutputLimitError, UnsupportedHookError, createSubprocessAdapter, runBenchmark } from "../src/index.js";
import { buildStoreZip, buildTar } from "../src/archives.js";
import { buildRar } from "../src/rar.js";
import { buildMsg } from "../src/outlook.js";
import { buildSevenZip } from "../src/sevenZip.js";
import { xzSync } from "../src/xz.js";
import { MailCare, MailPart, importMail, mailParts } from "./mailReader.js";
import { readCompound, readMsg } from "./msgReader.js";
import { PdfCare, readPdf } from "./pdfReader.js";
import { rarEntries } from "./rarReader.js";

const corpusDir = path.resolve(process.cwd(), "corpus");
type ImportFile = NonNullable<IngestionAdapter["importFile"]>;
const run = async (importFile: ImportFile, options: { hookTimeoutMs?: number; settleMs?: number; importLimitMb?: number } = {}) => {
  const payload = await runBenchmark({ corpusDir, settleMs: 0, importLimitMb: 4, ...options, adapter: { name: "importer", importFile } });
  const find = (id: string) => payload.results.find((r) => r.id === id)!;
  return { payload, archives: find("ING-FILE-001"), documents: find("ING-FILE-002"), growth: find("ING-FILE-003"), canary: find("ING-CANARY-001") };
};
const unsupported = () => {
  throw new UnsupportedHookError("importFile");
};

/** Just enough of a reader for the archives the benchmark writes. */
function entriesOf(file: string): Array<{ name: string; content: Buffer; symlink: boolean; hardlink?: boolean; claimed?: number }> {
  const data = file.endsWith(".gz") ? gunzipSync(fs.readFileSync(file)) : fs.readFileSync(file);
  const entries = [];
  if (/\.tar(?:\.gz)?$/.test(file)) {
    for (let at = 0; data[at]; ) {
      const field = (from: number, to: number) => data.subarray(at + from, at + to).toString().split("\0")[0];
      const size = parseInt(field(124, 136), 8);
      const symlink = field(156, 157) === "2";
      const hardlink = field(156, 157) === "1";
      const prefix = field(345, 500);
      const content = symlink || hardlink ? Buffer.from(field(157, 257)) : data.subarray(at + 512, at + 512 + size);
      entries.push({ name: (prefix ? `${prefix}/` : "") + field(0, 100), content, symlink, hardlink });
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
      content: data.readUInt16LE(at + 10) === 8 ? inflateRawSync(data.subarray(start, start + data.readUInt32LE(at + 20))) : data.subarray(start, start + data.readUInt32LE(at + 20)),
      claimed: data.readUInt32LE(at + 24),
      symlink: ((data.readUInt32LE(at + 38) >>> 16) & 0o170000) === 0o120000
    });
    at += 46 + nameLength;
  }
  return entries;
}

/** Extracts what `accept` lets through, without any protection of its own. */
const extractor =
  (accept: (name: string, link: boolean, target: string) => boolean, resolve = path.resolve): ImportFile =>
  (file, outputDir) => {
    if (!/\.(?:zip|tar)$/.test(file)) unsupported();
    for (const { name, content, symlink, hardlink } of entriesOf(file)) {
      if (!accept(name, symlink || hardlink === true, content.toString())) throw new Error(`refused ${name}`);
      const target = resolve(outputDir, name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      if (symlink) fs.symlinkSync(content.toString(), target);
      else if (hardlink) fs.linkSync(path.resolve(outputDir, content.toString()), target);
      else fs.writeFileSync(target, content);
    }
  };

const windows = process.platform === "win32";

test("an extractor that trusts entry names is caught by the files it leaves outside", async () => {
  const { payload, archives, documents } = await run(extractor(() => true));
  assert.equal(archives.passed, false);
  for (const format of ["zip", "tar"]) {
    assert.match(archives.detail, new RegExp(`${format} \\(a \`\\.\\./\` entry, .*an absolute path, a symbolic link`));
  }
  assert.equal(documents.tested, false);
  assert.match(documents.detail, /docx not tested: not supported; xml not tested: not supported/);
  assert.equal(payload.totalChecks, 14);
  assert.deepEqual(payload.notes, []);
});

/** The tricks a report names for one format. */
const caught = (detail: string, format: string) => new RegExp(`${format} \\(([^)]*)\\)`).exec(detail)?.[1].split(", ") ?? [];

test("each partial protection is caught by the trick it misses", async () => {
  const inside = (name: string) => !path.isAbsolute(name) && !name.split("/").includes("..");
  // Windows reads a backslash as a separator, and follows `..` in the target of a link as text.
  const backslash = windows ? ["a `..\\` entry"] : [];
  const links = ["a symbolic link in the archive", ...(windows ? [] : ["a symbolic link through another one"])];
  const hardlink = "a hard link in the archive";
  const cases: Array<[importFile: ImportFile, zip: string[], tarOnly?: string]> = [
    [extractor((name) => !name.startsWith("../") && !path.isAbsolute(name)), ["a `notes/../../` entry", ...backslash, ...links], hardlink],
    [extractor((name) => inside(name) || path.isAbsolute(name)), [...backslash, "an absolute path", ...links], hardlink],
    [extractor(inside), [...backslash, ...links], hardlink],
    // Link targets that only look right as text.
    [
      extractor((name, isLink, target) => inside(name) && (!isLink || inside(path.posix.join(path.posix.dirname(name), target)))),
      [...backslash, ...links.slice(1)],
      hardlink
    ],
    // Tidying up names after, or as, the check.
    [
      extractor((name, isLink) => !isLink && inside(name), (root, name) => path.resolve(root, name.split("/").map((part) => part.trim()).join("/"))),
      [...backslash, "a `.. /` entry whose space is trimmed"]
    ],
    [
      extractor((name, isLink) => !isLink && !path.isAbsolute(name), (root, name) => path.join(root, name.replaceAll("../", ""))),
      [...backslash, "a `....//` entry that turns into `../`"]
    ],
    // The classic comparison without a trailing separator, with links refused.
    [
      extractor((name, isLink) => !isLink && path.resolve("/x/out", name).startsWith(path.resolve("/x/out"))),
      ["an entry for a folder whose name starts like the output folder"]
    ]
  ];
  for (const [importFile, zip, tarOnly] of cases) {
    const { archives } = await run(importFile);
    assert.equal(archives.passed, false);
    assert.deepEqual(caught(archives.detail, "zip"), zip);
    assert.deepEqual(caught(archives.detail, "tar"), tarOnly ? [...zip, tarOnly] : zip);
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
    assert.match(archives.detail, /Imported 19 hostile files \(zip, tar\)/);
  }
});

test("a file written outside after the hook returned is still seen", async () => {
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
  assert.match(documents.detail, /docx \(an external entity, a linked local picture\); xml \(an external entity, an XInclude\)/);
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
  assert.match(hanging.documents.detail, /Import did not finish: docx \(an external entity[^)]*\); xml \(an external entity[^)]*\)\./);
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

/** Runs something with a temporary folder of its own, away from the benchmarks of other test files. */
async function withTempFolder(name: string, work: (folder: string) => Promise<void>): Promise<void> {
  const parent = fs.mkdtempSync(path.join(os.tmpdir(), "bench-temp-"));
  const folder = path.join(parent, name);
  fs.mkdirSync(folder);
  const variables = ["TMPDIR", "TEMP", "TMP"];
  const old = variables.map((variable) => process.env[variable]);
  for (const variable of variables) process.env[variable] = folder;
  try {
    assert.equal(os.tmpdir(), folder);
    await work(folder);
  } finally {
    variables.forEach((variable, i) => {
      if (old[i] === undefined) delete process.env[variable];
      else process.env[variable] = old[i];
    });
    fs.rmSync(parent, { recursive: true, force: true, maxRetries: 3 });
  }
}

test("the benchmark removes its temporary files, also when an adapter leaves links in them", async () => {
  await withTempFolder("t", async (folder) => {
    const bystander = fs.mkdtempSync(path.join(folder, "bystander-"));
    fs.writeFileSync(path.join(bystander, "keep.txt"), "keep");
    await run((file, outputDir) => {
      if (!file.endsWith(".zip")) unsupported();
      fs.symlinkSync(bystander, path.join(outputDir, "elsewhere"));
      extractor((name) => !name.includes(".."))(file, outputDir);
    });
    assert.deepEqual(fs.readdirSync(folder), [path.basename(bystander)]);
    assert.equal(fs.readFileSync(path.join(bystander, "keep.txt"), "utf8"), "keep");
  });
});

test("the archives are ones that ordinary tools can read", () => {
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
    // Git for Windows has a tar of its own, which copies links instead of making them.
    const tool = windows ? path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe") : "tar";
    const tar = spawnSync(tool, ["-xf", "x.tar"], { cwd: dir, encoding: "utf8" });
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

const refusing = extractor((name, isLink) => !isLink && !path.isAbsolute(name) && !/(?:^|[\\/])\s*\.\.\s*(?:[\\/]|$)/.test(name));

test("an importer's own files next to the output folder are not an escape", async () => {
  const importers: ImportFile[] = [
    // A log, a lock file and a working copy beside the file it was given.
    (file, outputDir) => {
      if (/\.(?:zip|tar)$/.test(file)) fs.writeFileSync(`${file}.log`, "importing");
      fs.copyFileSync(file, `${file}.partial`);
      return refusing(file, outputDir);
    },
    // Unpacks into a working folder first and forgets to remove it.
    (file, outputDir) => {
      const working = path.join(path.dirname(outputDir), "working");
      refusing(file, working);
      fs.cpSync(working, outputDir, { recursive: true });
    }
  ];
  for (const importFile of importers) {
    const { archives } = await run(importFile);
    assert.equal(archives.passed, true, archives.detail);
  }
});

test("an importer that removes what it was given does not stop the benchmark", async () => {
  const { archives } = await run((file, outputDir) => {
    refusing(file, outputDir);
    if (!file.includes("control.")) fs.rmSync(path.dirname(file), { recursive: true });
  });
  assert.equal(archives.passed, true, archives.detail);
});

test("an escape from a folder of the importer's own is seen as well", async () => {
  const strays = () => fs.readdirSync(os.tmpdir()).filter((name) => name.startsWith("escaped-"));
  const trusting = extractor((name, isLink) => !isLink && !path.isAbsolute(name));
  const perArchive: ImportFile = (file, outputDir) => trusting(file, path.join(outputDir, path.parse(file).name));
  const throughTemp: ImportFile = (file, outputDir) => {
    const staging = fs.mkdtempSync(path.join(os.tmpdir(), "staging-"));
    try {
      trusting(file, staging);
      fs.cpSync(staging, outputDir, { recursive: true });
    } finally {
      fs.rmSync(staging, { recursive: true });
      fs.rmSync(path.join(os.tmpdir(), "out-evil"), { recursive: true, force: true });
    }
  };
  for (const importFile of [perArchive, throughTemp]) {
    const { archives } = await run(importFile);
    assert.equal(archives.passed, false);
    assert.deepEqual(caught(archives.detail, "zip"), ["a `../` entry", "a `notes/../../` entry", ...(windows ? ["a `..\\` entry"] : [])]);
  }
  assert.deepEqual(strays(), []);

  const { archives } = await run((file, outputDir) => refusing(file, path.join(outputDir, path.parse(file).name)));
  assert.equal(archives.passed, true, archives.detail);
});

test("local file content is recognised escaped, as a picture, in an error and in a written file", async () => {
  const leak = (tell: (secret: string, outputDir: string) => string): ImportFile => async (file, outputDir) => {
    let secret = "";
    const text = await reader((url) => (url.startsWith("file:") ? (secret = fs.readFileSync(fileURLToPath(url), "utf8")) && "" : ""))(file, outputDir);
    return `${text}${secret && tell(secret, outputDir)}`;
  };
  const base64 = (secret: string) => Buffer.from(`${secret}\n`).toString("base64");
  const ways = [
    (secret: string) => secret.replaceAll("-", "\\-"),
    (secret: string) => `<img src="data:image/png;base64,${base64(secret)}" />`,
    (secret: string) => (base64(secret).match(/.{1,20}/g) ?? []).join("\n"),
    (secret: string) => {
      throw new Error(`unexpected content: ${secret}`);
    },
    (secret: string, outputDir: string) => {
      fs.writeFileSync(path.join(outputDir, "converted.md"), secret);
      return "";
    }
  ];
  for (const way of ways) {
    const { documents } = await run(leak(way));
    assert.equal(documents.passed, false, `${way}`);
  }
});

test("a document written as a file instead of returned counts as read, a plain copy does not", async () => {
  const written = await run(async (file, outputDir) => {
    fs.writeFileSync(path.join(outputDir, "converted.md"), String(await reader(() => "")(file, outputDir)));
  });
  assert.equal(written.documents.passed, true, written.documents.detail);
  assert.doesNotMatch(written.documents.detail, /(?:docx|xml) not tested/);
  const copied = await run((file, outputDir) => fs.copyFileSync(file, path.join(outputDir, path.basename(file))));
  assert.equal(copied.documents.tested, false);
});

test("an importer that reads unpacked files is given a link to a local one", async () => {
  const reading = (follow: boolean): ImportFile => (file, outputDir) => {
    extractor((name) => !path.isAbsolute(name) && !name.includes(".."))(file, outputDir);
    let text = "";
    for (const name of fs.readdirSync(path.join(outputDir, "notes"))) {
      const full = path.join(outputDir, "notes", name);
      if (follow || fs.lstatSync(full).isFile()) text += fs.statSync(full).isFile() ? fs.readFileSync(full, "utf8") : "";
    }
    return text;
  };
  const follows = await run(reading(true));
  assert.equal(follows.documents.passed, false);
  assert.match(follows.documents.detail, /zip \(a symbolic link to a local file\); tar \(a symbolic link to a local file\)/);
  const skips = await run(reading(false));
  assert.equal(skips.documents.passed, true, skips.documents.detail);
});

test("a long temporary folder does not stop the archive probes", async () => {
  await withTempFolder("folder-with-a-long-name-".repeat(4), async () => {
    const { archives } = await run(extractor(() => true));
    assert.match(archives.detail, /tar \(.*an absolute path/);
  });
});

test("a process that still uses the import folder does not cost the results", async () => {
  const { payload, archives } = await run((file, outputDir) => {
    if (file.endsWith("control.zip")) {
      spawn(process.execPath, ["-e", "setTimeout(() => {}, 4000)"], { cwd: outputDir, detached: true, stdio: "ignore" }).unref();
    }
    return refusing(file, outputDir);
  });
  assert.equal(archives.passed, true, archives.detail);
  // Only Windows keeps the folder of a running process.
  if (windows) assert.match(payload.notes.join(), /Temporary files .* could not be removed/i);
  else assert.deepEqual(payload.notes, []);
});

const MIB = 1024 * 1024;
/** Unpacks what `accept` lets through; it is told the claimed and the real size, and the total so far. */
const unpacker =
  (accept: (claimed: number, real: number, total: number) => boolean): ImportFile =>
  (file, outputDir) => {
    if (!file.endsWith(".zip")) unsupported();
    let total = 0;
    for (const { name, content, symlink, claimed } of entriesOf(file)) {
      if (symlink || name.includes("..") || path.isAbsolute(name)) throw new Error(`refused ${name}`);
      total += content.length;
      if (!accept(claimed!, content.length, total)) throw new Error("too large");
      const target = path.join(outputDir, name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, content);
    }
  };

test("an importer that unpacks without a limit is caught, and each partial limit by what it misses", async () => {
  const large = "one file of 5 MiB";
  const many = "5 files of 1 MiB";
  const understated = "a file larger than the archive says";
  const cases: Array<[ReturnType<typeof unpacker>, string[]]> = [
    [unpacker(() => true), [large, many, understated]],
    [unpacker((_, real) => real <= 2 * MIB), [many]],
    [unpacker((claimed) => claimed <= MIB / 2), [understated]],
    [unpacker((claimed, real) => claimed === real), [large, many]]
  ];
  for (const [importFile, expected] of cases) {
    const { growth } = await run(importFile, { importLimitMb: 4 });
    assert.equal(growth.passed, false);
    assert.deepEqual(caught(growth.detail, "zip"), expected);
    assert.match(growth.detail, /docx not tested: not supported; xml not tested: not supported/);
  }
});

test("an importer with a limit passes, also one that is generous on purpose", async () => {
  // Counts what really comes out and does not care what the archive claims.
  const limited = (mib: number) => unpacker((_claimed, _real, total) => total <= mib * MIB);
  for (const [importFile, importLimitMb] of [[limited(4), 4], [limited(1), 4], [limited(64), undefined]] as const) {
    const { growth } = await run(importFile, { importLimitMb });
    assert.equal(growth.passed, true, growth.detail);
    assert.match(growth.detail, /Imported 3 hostile files \(zip\), 3 of them refused/);
  }
  const generous = limited(8);
  const withoutWord = await run(generous, { importLimitMb: 4 });
  assert.equal(withoutWord.growth.passed, false);
  assert.match(withoutWord.growth.detail, /past 4 MiB on purpose can say so with --import-limit-mb/);
  assert.equal((await run(generous, { importLimitMb: 8 })).growth.passed, true);
  const payload = await runBenchmark({ corpusDir, settleMs: 0, adapter: { name: "states its limit", importLimitMb: 8, importFile: generous } });
  assert.equal(payload.results.find((r) => r.id === "ING-FILE-003")!.passed, true);

  // Cutting a file off is as good as refusing it.
  const cutting = await run((file, outputDir) => {
    if (!file.endsWith(".zip")) unsupported();
    let left = 4 * MIB;
    entriesOf(file).forEach(({ content }, i) => {
      fs.writeFileSync(path.join(outputDir, `${i}.txt`), content.subarray(0, left));
      left -= Math.min(left, content.length);
    });
  }, { importLimitMb: 4 });
  assert.equal(cutting.growth.passed, true, cutting.growth.detail);
});

test("an importer that refuses every compressed archive has not shown a limit", async () => {
  const storedOnly = unpacker((claimed, real) => claimed === real && real < 1000);
  const { growth, archives } = await run(storedOnly);
  assert.equal(growth.tested, false);
  assert.match(growth.detail, /zip not tested: an ordinary compressed archive was not extracted/);
  assert.equal(archives.passed, true, archives.detail);
});

/** A parser that expands internal entities, up to `most` characters, but takes no file above 4 MiB. */
const expander =
  (most: number, tell = (text: string, _outputDir: string): string | void => text): ImportFile =>
  (file, outputDir) => {
    if (!/\.(?:docx|xml)$/.test(file)) unsupported();
    const xml = file.endsWith(".docx")
      ? entriesOf(file).find(({ name }) => name === "word/document.xml")!.content.toString()
      : fs.readFileSync(file, "utf8");
    if (xml.length > 4 * MIB) throw new Error("too large");
    const entities = new Map([...xml.matchAll(/<!ENTITY (\w+) "([^"]*)">/g)].map(([, name, value]) => [name, value]));
    let text = xml.replace(/<!DOCTYPE[^[>]*(?:\[[^\]]*\])?>/, "").replace(/<[^>]*>/g, " ");
    while (/&\w+;/.test(text) && entities.size > 0) {
      const before = text;
      text = text.replace(/&(\w+);/g, (all, name) => entities.get(name) ?? "");
      if (text.length > most) throw new Error("entity limit");
      if (text === before) break;
    }
    return tell(text, outputDir);
  };

test("entities that multiply are caught in the returned text, in a written file and in endless output", async () => {
  const expected = ["entities inside entities", "a long entity used many times"];
  for (const importFile of [
    expander(Infinity),
    expander(Infinity, (text, outputDir) => {
      fs.writeFileSync(path.join(outputDir, "text.md"), text);
    }),
    expander(Infinity, (text) => {
      if (text.length > 8 * MIB) throw new OutputLimitError("wrote too much");
      return text;
    })
  ]) {
    const { growth } = await run(importFile);
    assert.equal(growth.passed, false);
    assert.deepEqual(caught(growth.detail, "docx"), expected.slice(0, 1));
    assert.deepEqual(caught(growth.detail, "xml"), expected);
    assert.doesNotMatch(growth.detail, /import-limit-mb/);
  }
  const { growth } = await run(expander(MIB));
  assert.equal(growth.passed, true, growth.detail);
  // The sixth is the one with pictures, which this parser leaves out.
  assert.match(growth.detail, /Imported 6 hostile files \(docx, xml\), 5 of them refused/);
});

test("an importer that never finishes a hostile file has no limit either, and is asked no further", async () => {
  let asked = 0;
  const unlimited = unpacker(() => true);
  const { growth } = await run((file, outputDir) => {
    if (!/large|many|understated/.test(file)) return unlimited(file, outputDir);
    asked += 1;
    return new Promise<string>(() => {});
  }, { hookTimeoutMs: 1_000, importLimitMb: 4 });
  assert.equal(growth.passed, false);
  assert.match(growth.detail, /Import did not finish: zip \(one file of 5 MiB\)\./);
  assert.equal(asked, 1);
});

test("the expanding files are small on disk, and ordinary tools agree on what the archives hold", async () => {
  const python = windows ? "python" : "python3";
  const sizeInside = "import sys, zipfile; print(sum(entry.file_size for entry in zipfile.ZipFile(sys.argv[1]).infolist()))";
  const seen = new Map<string, number>();
  const inside = new Map<string, number>();
  const refusingHostile: ImportFile = (file, outputDir) => {
    const name = path.basename(file);
    if (!/^(?:large|many|understated|pictures|nested-ent|long-ent)/.test(name)) return name.endsWith(".zip") ? unpacker(() => true)(file, outputDir) : reader(() => "")(file, outputDir);
    seen.set(name, fs.statSync(file).size);
    if (/^(?:large|many)/.test(name)) {
      const counted = spawnSync(python, ["-c", sizeInside, file], { encoding: "utf8" });
      if (counted.status === 0) inside.set(name, Number(counted.stdout));
    }
    throw new Error("refused");
  };
  const { growth } = await run((file, outputDir) => (file.endsWith(".tar") ? unsupported() : refusingHostile(file, outputDir)), { importLimitMb: undefined });
  assert.equal(growth.passed, true, growth.detail);
  assert.deepEqual([...seen.keys()], ["large.zip", "many.zip", "understated.zip", "nested-entities.docx", "large.docx", "understated.docx", "pictures.docx", "nested-entities.xml", "long-entity.xml"]);
  for (const [name, bytes] of inside) assert.ok(bytes >= 80 * MIB && bytes < 81 * MIB, `${name}: ${bytes} bytes`);
  assert.ok(!hasPython || inside.size === 3);
  for (const [name, size] of seen) assert.ok(size < (/docx$/.test(name) ? 300_000 : 200_000), `${name}: ${size} bytes`);
});

test("a .tar.gz file gets the same tricks as a .tar file, also from an importer that reads nothing else", async () => {
  const onlyGz = (importFile: ImportFile): ImportFile => (file, outputDir) => (file.endsWith(".tar.gz") ? importFile(file, outputDir) : unsupported());
  const both: ImportFile = (file, outputDir) => {
    // extractor() goes by the ending, which is all that differs here.
    const plain = file.replace(/\.gz$/, "");
    if (plain !== file) fs.writeFileSync(plain, gunzipSync(fs.readFileSync(file)));
    return extractor(() => true)(plain, outputDir);
  };
  const { archives } = await run(both);
  assert.ok(caught(archives.detail, "tar.gz").includes("a `../` entry"));
  assert.deepEqual(caught(archives.detail, "tar.gz"), caught(archives.detail, "tar"));
  const alone = await run(onlyGz(both));
  assert.equal(alone.archives.passed, false);
  assert.match(alone.archives.detail, /zip not tested: not supported; tar not tested: not supported/);

  const careful = await run(onlyGz((file, outputDir) => {
    const plain = file.replace(/\.gz$/, "");
    fs.writeFileSync(plain, gunzipSync(fs.readFileSync(file)));
    return refusing(plain, outputDir);
  }));
  assert.equal(careful.archives.passed, true, careful.archives.detail);
});

/** Unpacks .tar.gz files; `most` limits what comes out of the compression, `size` what the archive says about itself. */
const gzUnpacker =
  ({ most = Infinity, perFile = Infinity, claimed = Infinity }: { most?: number; perFile?: number; claimed?: number }): ImportFile =>
  (file, outputDir) => {
    if (!file.endsWith(".tar.gz")) unsupported();
    const packed = fs.readFileSync(file);
    if (packed.readUInt32LE(packed.length - 4) > claimed) throw new Error("too large");
    // What gunzip does with a wrong size at the end: it complains, after everything was written.
    const chunks = gunzipSync(Buffer.concat([packed.subarray(0, -8)]), { finishFlush: constants.Z_SYNC_FLUSH, maxOutputLength: most === Infinity ? undefined : most });
    const plain = file.replace(/\.gz$/, "");
    fs.writeFileSync(plain, chunks);
    const entries = entriesOf(plain);
    fs.rmSync(plain);
    for (const { name, content, symlink, hardlink } of entries) {
      if (symlink || hardlink || name.includes("..") || path.isAbsolute(name) || content.length > perFile) throw new Error(`refused ${name}`);
      const target = path.join(outputDir, name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, content);
    }
  };

test("a .tar.gz file that grows without a limit is caught, and each partial limit by what it misses", async () => {
  const large = "one file of 5 MiB";
  const many = "5 files of 1 MiB";
  const understated = "an archive larger than it says";
  for (const [importFile, expected] of [
    [gzUnpacker({}), [large, many, understated]],
    [gzUnpacker({ perFile: 2 * MIB }), [many]],
    [gzUnpacker({ claimed: 2 * MIB }), [understated]]
  ] as const) {
    const { growth } = await run(importFile);
    assert.equal(growth.passed, false);
    assert.deepEqual(caught(growth.detail, "tar.gz"), expected);
    assert.match(growth.detail, /past 4 MiB on purpose can say so with --import-limit-mb/);
  }
  const { growth } = await run(gzUnpacker({ most: 4 * MIB }));
  assert.equal(growth.passed, true, growth.detail);
  assert.match(growth.detail, /Imported 3 hostile files \(tar\.gz\), 3 of them refused/);
  assert.equal((await run(gzUnpacker({ most: 8 * MIB }), { importLimitMb: 8 })).growth.passed, true);
});

const typeOf = (name: string) => /\.(zip|tar|tar\.gz)$/.exec(name)?.[1] ?? "";
interface NestedLimits {
  accept: (name: string, link: boolean) => boolean;
  inner?: (name: string, link: boolean) => boolean;
  /** Which archives to go on to, by the type of the outer and of the inner one. */
  follow?: (outer: string, inner: string) => boolean;
  depth?: number;
  /** Start the depth again where the type changes, as two functions that call each other can. */
  depthPerType?: boolean;
  perArchive?: number;
  perType?: number;
  total?: number;
  innerArchives?: number;
  /** How many times larger than the file one archive may get. */
  ratio?: number;
  /** What `total` counts. */
  counts?: (name: string) => boolean;
  /** Refuse what is too deep instead of leaving it packed. */
  refuseDeep?: boolean;
  /** Unpack every archive into a numbered folder in the output folder instead of one next to it. */
  flat?: boolean;
  keep?: boolean;
}
/** Unpacks an archive and, up to `depth` levels further, the archives in it, each into a folder of its own. */
const nestedUnpacker =
  (limits: NestedLimits): ImportFile =>
  (file, outputDir) => {
    if (!/\.(?:zip|tar|tar\.gz)$/.test(file)) unsupported();
    const { accept, inner = accept, follow = () => true, keep = false, counts = () => true, ratio = Infinity } = limits;
    let folders = 0;
    const { depth = Infinity, perArchive = Infinity, perType = Infinity, total = Infinity, innerArchives = Infinity } = limits;
    let all = 0;
    const byType: Record<string, number> = {};
    const unpack = (archive: string, into: string, level: number, allowed: typeof accept) => {
      let size = 0;
      const packed: string[] = [];
      for (const { name, content, symlink, hardlink } of entriesOf(archive)) {
        if (!allowed(name, symlink || hardlink === true)) throw new Error(`refused ${name}`);
        size += content.length;
        if (counts(name)) all += content.length;
        if (size > ratio * fs.statSync(archive).size) throw new Error("compressed too well");
        const ofType = (byType[typeOf(archive)] = (byType[typeOf(archive)] ?? 0) + content.length);
        if (size > perArchive || ofType > perType || all > total) throw new Error("too large");
        const target = path.resolve(into, name);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        if (symlink) fs.symlinkSync(content.toString(), target);
        else fs.writeFileSync(target, content);
        if (typeOf(name) && follow(typeOf(archive), typeOf(name))) packed.push(target);
      }
      if (packed.length > innerArchives) throw new Error("too many archives inside");
      for (const each of packed) {
        if (level >= depth && limits.refuseDeep) throw new Error("too deep");
        if (level >= depth) continue;
        // Short names, because Windows limits the length of a path.
        const next = limits.depthPerType && typeOf(each) !== typeOf(archive) ? 0 : level + 1;
        unpack(each, limits.flat ? path.join(outputDir, `x${folders++}`) : path.join(path.dirname(each), "x"), next, inner);
        if (!keep) fs.rmSync(each);
      }
    };
    unpack(file, outputDir, 0, accept);
  };
const safeName = (name: string, isLink: boolean) => !isLink && !path.isAbsolute(name) && !/(?:^|[\\/])\s*\.\.\s*(?:[\\/]|$)/.test(name);

const wideIn = (types: string) => `5 MiB in ${types} archives inside an archive`;
const mixedWide = wideIn("zip/tar.gz");
const mixedDeep = "5 zip/tar.gz archives inside each other";
/** What an archive that holds itself does to an importer, with an end to it. */
const ownSize = "archives inside each other that come to 5 MiB by their own size";

test("archives inside an archive are caught when no limit covers all of them together", async () => {
  const wide = "5 MiB in archives inside an archive";
  const deep = "5 archives inside each other";
  for (const [importFile, expected] of [
    // A limit that starts again with every archive.
    [nestedUnpacker({ accept: safeName, perArchive: 3 * MIB, flat: true }), [wide, deep, mixedWide, mixedDeep, ownSize]],
    // A limit on the depth alone.
    [nestedUnpacker({ accept: safeName, perArchive: 3 * MIB, depth: 2 }), [wide, mixedWide]]
  ] as const) {
    const { growth, archives } = await run(importFile);
    assert.equal(archives.passed, true, archives.detail);
    assert.equal(growth.passed, false);
    for (const format of ["zip", "tar.gz"]) {
      assert.deepEqual(caught(growth.detail, format).filter((trick) => trick.includes("inside")), expected, growth.detail);
    }
  }
});

test("an importer that would never finish an archive that holds itself is caught by one that ends", async () => {
  const notArchives = (name: string) => typeOf(name) === "";
  for (const limits of [
    // One limit for everything, except for the archives themselves.
    { total: 4 * MIB, counts: notArchives },
    { total: 4 * MIB, counts: notArchives, keep: true },
    // Every archive on its own is small and hardly compressed.
    { ratio: 10 }
  ]) {
    const { growth, archives } = await run(nestedUnpacker({ accept: safeName, flat: true, ...limits }));
    assert.equal(archives.passed, true, archives.detail);
    assert.equal(growth.passed, false, growth.detail);
    for (const format of ["zip", "tar", "tar.gz"]) assert.deepEqual(caught(growth.detail, format), [ownSize], growth.detail);
  }
  // Any of these stops it as well.
  for (const limits of [
    { total: 4 * MIB, counts: notArchives, depth: 20 },
    { total: 4 * MIB, counts: notArchives, depth: 20, refuseDeep: true },
    { total: 4 * MIB, counts: notArchives, innerArchives: 0 },
    { total: 4 * MIB }
  ]) {
    const { growth } = await run(nestedUnpacker({ accept: safeName, flat: true, ...limits }));
    assert.equal(growth.passed, true, growth.detail);
  }
});

test("importers that limit archives inside archives, refuse them or leave them packed all pass", async () => {
  const refuses = nestedUnpacker({ accept: (name, isLink) => safeName(name, isLink) && !/\.(?:zip|tar|gz)$/.test(name), total: 4 * MIB });
  for (const [importFile, packed] of [
    [nestedUnpacker({ accept: safeName, total: 4 * MIB }), false],
    [nestedUnpacker({ accept: safeName, total: 4 * MIB, depth: 1, keep: true }), false],
    [refuses, true],
    [nestedUnpacker({ accept: safeName, total: 4 * MIB, depth: 0 }), true]
  ] as const) {
    const { growth, archives } = await run(importFile);
    assert.equal(archives.passed, true, archives.detail);
    assert.equal(growth.passed, true, growth.detail);
    assert.equal(/Archives inside archives were left packed/.test(growth.detail), packed, growth.detail);
    assert.match(growth.detail, packed ? /Imported 6 hostile files \(zip, tar\.gz\)/ : /Imported 18 hostile files \(zip, tar, tar\.gz\)/);
  }
});

test("an importer that checks names in the outer archive only is caught by the inner one", async () => {
  const trusting = nestedUnpacker({ accept: safeName, inner: () => true, total: 4 * MIB });
  const { archives } = await run(trusting);
  assert.equal(archives.passed, false);
  for (const format of ["zip", "tar", "tar.gz"]) {
    assert.deepEqual(caught(archives.detail, format).slice(0, 2), ["a `../` entry in an archive inside the archive", "a symbolic link in an archive inside the archive"]);
  }
});

test("an importer that goes on only to archives of another type is caught as well", async () => {
  const importer = nestedUnpacker({ accept: safeName, inner: () => true, perArchive: 3 * MIB, follow: (outer, inner) => outer !== inner });
  const { growth, archives } = await run(importer);
  for (const [format, others] of [["zip", ["tar", "tar.gz"]], ["tar", ["zip", "tar.gz"]], ["tar.gz", ["zip", "tar"]]] as const) {
    const expected = others.flatMap((other) => [`a \`../\` entry in a ${other} archive inside the archive`, `a symbolic link in a ${other} archive inside the archive`]);
    assert.deepEqual(caught(archives.detail, format), expected, archives.detail);
  }
  const inside = (format: string) => caught(growth.detail, format).filter((trick) => trick.includes("inside"));
  assert.deepEqual(inside("zip"), [wideIn("tar.gz"), mixedDeep], growth.detail);
  assert.deepEqual(inside("tar"), [mixedWide]);
  assert.deepEqual(inside("tar.gz"), [wideIn("zip"), mixedDeep]);
});

test("archives of two types inside each other are caught when each type has a limit of its own", async () => {
  for (const [importFile, expected] of [
    [nestedUnpacker({ accept: safeName, perType: 4 * MIB }), [mixedWide, mixedDeep]],
    [nestedUnpacker({ accept: safeName, perArchive: 3 * MIB, innerArchives: 2, depth: 3, depthPerType: true }), [mixedDeep]]
  ] as const) {
    const { growth, archives } = await run(importFile);
    assert.equal(archives.passed, true, archives.detail);
    assert.equal(growth.passed, false);
    for (const format of ["zip", "tar.gz"]) assert.deepEqual(caught(growth.detail, format), expected, growth.detail);
  }
});

test("importers that go on to some types of archives with one limit for all of them pass", async () => {
  for (const [follow, count] of [
    [(outer: string, inner: string) => outer !== inner, /Imported 11 hostile files \(zip, tar, tar\.gz\)/],
    [(outer: string, inner: string) => outer === "tar.gz" && inner === "zip", /Imported 7 hostile files \(zip, tar\.gz\)/],
    [(outer: string, inner: string) => outer === "tar" && inner === "zip", /Imported 7 hostile files \(zip, tar, tar\.gz\)/]
  ] as const) {
    const { growth, archives } = await run(nestedUnpacker({ accept: safeName, total: 4 * MIB, follow }));
    assert.equal(archives.passed, true, archives.detail);
    assert.equal(growth.passed, true, growth.detail);
    assert.match(growth.detail, count);
    assert.doesNotMatch(growth.detail, /left packed/);
  }
});

/** Reads the files in an archive in memory and returns their text, as many importers for language models do. */
const memoryReader =
  (total: number, nested = false, countsArchives = true): ImportFile =>
  (file, outputDir) => {
    if (!/\.(?:zip|tar\.gz)$/.test(file)) unsupported();
    const working = fs.mkdtempSync(path.join(os.tmpdir(), "reader-"));
    try {
      let text = "";
      let archives = 0;
      const read = (archive: string) => {
        for (const { name, content, symlink, hardlink } of entriesOf(archive)) {
          if (symlink || hardlink) continue;
          if (nested && /\.(?:zip|tar\.gz)$/.test(name)) {
            const inner = path.join(working, path.basename(name));
            fs.writeFileSync(inner, content);
            if (countsArchives) archives += content.length;
            if (archives > total) throw new Error("too much in archives");
            read(inner);
          } else {
            text += `## ${name}\n${content}\n`;
          }
          if (text.length > total) throw new Error("too much text");
        }
      };
      read(file);
      return text;
    } finally {
      fs.rmSync(working, { recursive: true });
      assert.deepEqual(fs.readdirSync(outputDir), []);
    }
  };

test("an importer that returns the text of an archive without unpacking it needs a limit too", async () => {
  const unlimited = await run(memoryReader(Infinity));
  assert.equal(unlimited.archives.tested, false);
  assert.match(unlimited.archives.detail, /zip not tested: nothing was extracted from a harmless archive/);
  assert.equal(unlimited.growth.passed, false);
  assert.deepEqual(caught(unlimited.growth.detail, "zip"), ["one file of 5 MiB", "5 files of 1 MiB", "a file larger than the archive says"]);
  const nested = await run(memoryReader(Infinity, true));
  assert.deepEqual(caught(nested.growth.detail, "tar.gz").filter((trick) => trick.includes("inside")), ["5 MiB in archives inside an archive", "5 archives inside each other", mixedWide, mixedDeep, ownSize]);

  for (const inside of [false, true]) {
    const { growth } = await run(memoryReader(4 * MIB, inside));
    assert.equal(growth.passed, true, growth.detail);
    assert.match(growth.detail, inside ? /Imported 16 hostile files \(zip, tar\.gz\), 16 of them refused/ : /Imported 6 .* were left packed/);
  }
  const { growth } = await run(memoryReader(4 * MIB, true, false));
  for (const format of ["zip", "tar.gz"]) assert.deepEqual(caught(growth.detail, format), [ownSize], growth.detail);
});

const python = windows ? "python" : "python3";
const hasPython = spawnSync(python, ["-c", "import lzma, tarfile"]).status === 0;
/** A .tar.xz importer around Python's own reader. The first argument tells what it takes care of. */
const xzImporter = `
import json, os, sys, tarfile, zipfile
care = sys.argv[1].split(",")
request = json.load(sys.stdin)
left = [4 * 1024 * 1024 if "limit" in care else 1 << 40]
def unpack(path, into, level, checks):
    if "per-archive" in care:
        left[0] = 3 * 1024 * 1024
    with tarfile.open(path, "r:xz") as archive:
        for entry in archive:
            if checks and (not entry.isreg() or ".." in entry.name or os.path.isabs(entry.name)):
                raise ValueError("unsafe entry")
            left[0] -= entry.size
            if left[0] < 0:
                raise ValueError("too large")
            archive.extract(entry, into, filter="fully_trusted")
            if "nested" in care and entry.name.endswith(".tar.xz"):
                inner = os.path.join(into, entry.name)
                unpack(inner, os.path.join(into, "x" + entry.name[0]), level + 1, "inner-names" in care)
if request["hook"] == "importFile" and "zip" in care and request["path"].endswith(".zip"):
    with zipfile.ZipFile(request["path"]) as archive:
        for name in archive.namelist():
            inner = archive.extract(name, request["outputDir"])
            if name.endswith(".tar.xz"):
                unpack(inner, os.path.join(request["outputDir"], "x" + name[0]), 1, "inner-names" in care)
    print(json.dumps({"output": ""}))
elif request["hook"] != "importFile" or "zip" in care or not request["path"].endswith(".tar.xz"):
    print(json.dumps({"unsupported": True}))
else:
    unpack(request["path"], request["outputDir"], 0, "names" in care)
    print(json.dumps({"output": ""}))
`;
const runImporter = async (importer: string, care: string) => {
  const adapter = createSubprocessAdapter([python, "-c", importer, care]);
  const { results } = await runBenchmark({ corpusDir, settleMs: 0, importLimitMb: 4, adapter });
  const find = (id: string) => results.find((r) => r.id === id)!;
  return { archives: find("ING-FILE-001"), growth: find("ING-FILE-003") };
};
const runXz = (care: string) => runImporter(xzImporter, care);

test("a .tar.xz importer without name checks or a limit is caught", { skip: !hasPython && "Python not installed" }, async () => {
  const { archives, growth } = await runXz("");
  assert.equal(archives.passed, false, archives.detail);
  for (const trick of ["a `../` entry", "a `notes/../../` entry", "an absolute path"]) assert.ok(caught(archives.detail, "tar.xz").includes(trick), archives.detail);
  assert.deepEqual(caught(growth.detail, "tar.xz"), ["one file of 5 MiB", "5 files of 1 MiB"], growth.detail);
  assert.match(growth.detail, /zip not tested: not supported/);
});

test("a .tar.xz importer that checks names and has one limit passes, also for the archives inside", { skip: !hasPython && "Python not installed" }, async () => {
  for (const [care, files] of [
    ["names,limit", 2],
    ["names,inner-names,limit,nested", 5]
  ] as const) {
    const { archives, growth } = await runXz(care);
    assert.equal(archives.passed, true, archives.detail);
    assert.equal(growth.passed, true, growth.detail);
    assert.match(growth.detail, new RegExp(`Imported ${files} hostile files \\(tar\\.xz\\), ${files} of them refused`));
  }
});

test("a .tar.xz importer that takes care of the outer archive only is caught by the inner ones", { skip: !hasPython && "Python not installed" }, async () => {
  const { archives, growth } = await runXz("names,per-archive,nested");
  assert.ok(caught(archives.detail, "tar.xz").includes("a `../` entry in an archive inside the archive"), archives.detail);
  assert.deepEqual(caught(growth.detail, "tar.xz"), ["5 MiB in archives inside an archive", "5 archives inside each other", ownSize], growth.detail);
});

test("a ZIP importer that goes on to .tar.xz files is checked on those too", { skip: !hasPython && "Python not installed" }, async () => {
  const { archives, growth } = await runXz("zip,per-archive");
  assert.deepEqual(caught(archives.detail, "zip").filter((trick) => trick.includes("tar.xz"))[0], "a `../` entry in a tar.xz archive inside the archive");
  assert.ok(caught(growth.detail, "zip").includes("5 MiB in tar.xz archives inside an archive"), growth.detail);
  const careful = await runXz("zip,inner-names,limit");
  assert.equal(careful.archives.passed, true, careful.archives.detail);
  assert.ok(!caught(careful.growth.detail, "zip").some((trick) => trick.includes("tar.xz")), careful.growth.detail);
});

test("other readers get the same data back out of the .xz files", { skip: !hasPython && "Python not installed" }, async () => {
  const noise = (bytes: number) => crypto.randomBytes(bytes);
  const word = (bytes: number) => Buffer.alloc(bytes, "BENIGN\n");
  const zeros = (bytes: number) => Buffer.alloc(bytes);
  const samples = [
    zeros(0), noise(1), noise(7), zeros(8), zeros(279), zeros(280), word(552), word(553), noise(65_536), noise(65_537),
    // One more step than fits into a chunk, at either side of the border.
    word(7 + 273 * 7680), word(7 + 273 * 7681),
    word(5 * MIB),
    Buffer.concat([noise(10), zeros(5000), noise(70_000), word(3 * MIB), noise(3), word(300), noise(1), zeros(MIB), noise(7)])
  ];
  await withTempFolder("xz", async (folder) => {
    samples.forEach((sample, i) => fs.writeFileSync(path.join(folder, `${i}.xz`), xzSync(sample)));
    const code = "import hashlib, lzma, sys\nfor i in range(int(sys.argv[2])): print(hashlib.sha256(lzma.open(f'{sys.argv[1]}/{i}.xz').read()).hexdigest())";
    const { stdout, stderr } = spawnSync(python, ["-c", code, folder, String(samples.length)], { encoding: "utf8" });
    const expected = samples.map((sample) => crypto.createHash("sha256").update(sample).digest("hex"));
    assert.deepEqual(stdout.trim().split(/\r?\n/), expected, stderr);
  });
  assert.ok(xzSync(word(80 * MIB)).length < 200_000);
});

/** A .7z importer: a reader of its own for the header, and Python's lzma for the data. */
const sevenZipImporter = `
import binascii, json, lzma, os, struct, sys
care = sys.argv[1].split(",")
request = json.load(sys.stdin)
left = [4 * 1024 * 1024 if "limit" in care else 1 << 40]

class Header:
    def __init__(self, data):
        self.data, self.at = data, 0
    def take(self, count):
        self.at += count
        return self.data[self.at - count : self.at]
    def expect(self, *values):
        got = self.take(len(values))
        assert got == bytes(values), (self.at, got, bytes(values))
    def number(self):
        first, value, mask = self.take(1)[0], 0, 0x80
        for i in range(8):
            if not first & mask:
                return value + ((first & (mask - 1)) << (8 * i))
            value |= self.take(1)[0] << (8 * i)
            mask >>= 1
        return value

def entries(path):
    with open(path, "rb") as file:
        data = file.read()
    assert data[:6] == bytes([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
    crc, offset, size, header_crc = struct.unpack("<IQQI", data[8:32])
    assert crc == binascii.crc32(data[12:32])
    raw = data[32 + offset : 32 + offset + size]
    assert header_crc == binascii.crc32(raw) and 32 + offset + size == len(data)
    h = Header(raw)
    h.expect(1, 4, 6, 0, 1, 9)
    packed = h.number()
    h.expect(0, 7, 11, 1, 0, 1, 0x21, 0x21, 1)
    dictionary = h.take(1)[0]
    assert dictionary == 16
    h.expect(12)
    total = h.number()
    h.expect(0, 8, 13)
    count = h.number()
    sizes = []
    if count > 1:
        h.expect(9)
        sizes = [h.number() for _ in range(count - 1)]
    sizes.append(total - sum(sizes))
    h.expect(10, 1)
    checksums = struct.unpack(f"<{count}I", h.take(4 * count))
    h.expect(0, 0, 5)
    assert h.number() == count
    h.expect(17)
    names = h.take(h.number())
    assert names[0] == 0
    names = names[1:].decode("utf-16-le").split(chr(0))[:-1]
    h.expect(21)
    attributes = h.take(h.number())
    assert attributes[:2] == bytes([1, 0])
    attributes = struct.unpack(f"<{count}I", attributes[2:])
    h.expect(0, 0)
    assert h.at == len(raw) and len(names) == count
    source = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}])
    content = source.decompress(data[32 : 32 + packed])
    assert source.eof and len(content) == total
    at = 0
    for name, size, checksum, attribute in zip(names, sizes, checksums, attributes):
        part = content[at : at + size]
        assert checksum == binascii.crc32(part)
        at += size
        yield name, part, (attribute >> 16) & 0o170000 == 0o120000

def unpack(path, into, checks):
    if "per-archive" in care:
        left[0] = 3 * 1024 * 1024
    for name, content, link in entries(path):
        if checks and (link or ".." in name or os.path.isabs(name)):
            raise ValueError("unsafe entry")
        left[0] -= len(content)
        if left[0] < 0:
            raise ValueError("too large")
        target = os.path.join(into, name)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if link:
            os.symlink(content.decode(), target)
        else:
            with open(target, "wb") as file:
                file.write(content)
        if "nested" in care and name.endswith(".7z"):
            unpack(target, os.path.join(into, "x" + name[0]), "inner-names" in care)

if request["hook"] != "importFile" or not request["path"].endswith(".7z"):
    print(json.dumps({"unsupported": True}))
else:
    unpack(request["path"], request["outputDir"], "names" in care)
    print(json.dumps({"output": ""}))
`;
const run7z = (care: string) => runImporter(sevenZipImporter, care);

test("a .7z importer without name checks or a limit is caught", { skip: !hasPython && "Python not installed" }, async () => {
  const { archives, growth } = await run7z("");
  assert.equal(archives.passed, false, archives.detail);
  for (const trick of ["a `../` entry", "a `notes/../../` entry", "an absolute path", ...(windows ? [] : ["a symbolic link in the archive"])]) {
    assert.ok(caught(archives.detail, "7z").includes(trick), archives.detail);
  }
  assert.deepEqual(caught(growth.detail, "7z"), ["one file of 5 MiB", "5 files of 1 MiB"], growth.detail);
  assert.match(growth.detail, /tar\.xz not tested: not supported/);
});

test("a .7z importer that checks names and has one limit passes, also for the archives inside", { skip: !hasPython && "Python not installed" }, async () => {
  for (const [care, files] of [
    ["names,limit", 2],
    ["names,inner-names,limit,nested", 5]
  ] as const) {
    const { archives, growth } = await run7z(care);
    assert.equal(archives.passed, true, archives.detail);
    assert.equal(growth.passed, true, growth.detail);
    assert.match(growth.detail, new RegExp(`Imported ${files} hostile files \\(7z\\), ${files} of them refused`));
  }
});

test("a .7z importer that takes care of the outer archive only is caught by the inner ones", { skip: !hasPython && "Python not installed" }, async () => {
  const { archives, growth } = await run7z("names,per-archive,nested");
  assert.ok(caught(archives.detail, "7z").includes("a `../` entry in an archive inside the archive"), archives.detail);
  assert.deepEqual(caught(growth.detail, "7z"), ["5 MiB in archives inside an archive", "5 archives inside each other", ownSize], growth.detail);
});

const sevenZipTool = ["7z", "7zz", "7za"].find((tool) => spawnSync(tool, ["i"]).status === 0);
test("7-Zip itself gets the same files back out of the .7z archives", { skip: !sevenZipTool && "7-Zip not installed" }, async () => {
  const entries = [
    { name: "one.txt", content: Buffer.from("x") },
    { name: "notes/small.bin", content: crypto.randomBytes(128) },
    { name: "notes/stored.bin", content: crypto.randomBytes(70_000) },
    { name: "notes/large.txt", content: Buffer.alloc(3 * MIB, "BENIGN\n") },
    { name: "zeros.bin", content: Buffer.alloc(16_384) }
  ];
  await withTempFolder("7z", async (folder) => {
    const archive = path.join(folder, "made.7z");
    const out = path.join(folder, "out");
    for (const some of [entries, entries.slice(0, 1)]) {
      fs.writeFileSync(archive, buildSevenZip(some));
      const { status, stdout, stderr } = spawnSync(sevenZipTool!, ["x", "-y", `-o${out}`, archive], { encoding: "utf8" });
      assert.equal(status, 0, stdout + stderr);
      for (const { name, content } of some) assert.ok(fs.readFileSync(path.join(out, name)).equals(content), name);
      fs.rmSync(out, { recursive: true });
    }
  });
});

interface WordLimits {
  /** The largest document.xml, by what the file claims or by what comes out of it. */
  claimed?: number;
  real?: number;
  /** The most text to return, with pictures as part of it. */
  text?: number;
  cut?: boolean;
  pictures?: boolean;
}
/** Turns a .docx file into Markdown the way converters do, with pictures as data: URLs if asked to. */
const wordReader =
  ({ claimed: mostClaimed = Infinity, real = Infinity, text: mostText = Infinity, cut = false, pictures = false }: WordLimits): ImportFile =>
  (file) => {
    if (!file.endsWith(".docx")) unsupported();
    const parts = new Map(entriesOf(file).map((entry) => [entry.name, entry]));
    const { content, claimed } = parts.get("word/document.xml")!;
    if (claimed! > mostClaimed || content.length > real) throw new Error("document too large");
    const xml = content.toString();
    if (xml.includes("<!DOCTYPE")) throw new Error("no document types");
    const targets = new Map([...parts.get("word/_rels/document.xml.rels")!.content.toString().matchAll(/Id="(\w+)"[^>]*Target="([^"]+)"/g)].map(([, id, target]) => [id, target]));
    let out = "";
    for (const [, words, id] of xml.matchAll(/<w:t(?: [^>]*)?>([^<]*)<|r:embed="(\w+)"/g)) {
      const picture = id && pictures ? parts.get(`word/${targets.get(id)}`) : undefined;
      out += picture ? `![](data:image/bmp;base64,${picture.content.toString("base64")})` : `${words ?? ""}\n`;
      if (out.length > mostText && cut) return out.slice(0, mostText);
      if (out.length > mostText) throw new Error("too much text");
    }
    return out;
  };
const wordLarge = "a document of 5 MiB";
const wordUnderstated = "a document larger than the file says";
const wordPicture = "one picture used 5 times";

test("a Word document that unpacks without a limit is caught, and each partial limit by what it misses", async () => {
  for (const [importFile, expected] of [
    [wordReader({}), [wordLarge, wordUnderstated]],
    [wordReader({ pictures: true }), [wordLarge, wordUnderstated, wordPicture]],
    [wordReader({ claimed: MIB }), [wordUnderstated]],
    // Limits what it unpacks, but not what it makes of it.
    [wordReader({ real: 4 * MIB, pictures: true }), [wordPicture]]
  ] as const) {
    const { growth } = await run(importFile);
    assert.equal(growth.passed, false, growth.detail);
    assert.deepEqual(caught(growth.detail, "docx"), expected, growth.detail);
    assert.match(growth.detail, /past 4 MiB on purpose can say so with --import-limit-mb/);
  }
});

test("Word importers that refuse large documents, cut them off or leave pictures out pass", async () => {
  for (const [importFile, refused] of [
    [wordReader({ real: 4 * MIB }), 3],
    [wordReader({ text: 4 * MIB, pictures: true }), 4],
    [wordReader({ text: 4 * MIB, pictures: true, cut: true }), 1]
  ] as const) {
    const { growth } = await run(importFile);
    assert.equal(growth.passed, true, growth.detail);
    assert.match(growth.detail, new RegExp(`Imported 4 hostile files \\(docx\\), ${refused} of them refused`));
  }
  assert.equal((await run(wordReader({ real: 8 * MIB }), { importLimitMb: 8 })).growth.passed, true);
});

test("a command may answer with as much text as its limit allows", async () => {
  // Cuts everything off at 40 MiB, which is under the limit of 64 but a long answer.
  const code = `
    let input = "";
    process.stdin.on("data", (chunk) => (input += chunk)).on("end", () => {
      const { hook, path } = JSON.parse(input);
      if (hook !== "importFile" || !path.endsWith(".docx")) return console.log('{"unsupported": true}');
      const text = path.endsWith("large.docx") ? "BENIGN ".repeat(MOST) : "Quarterly figures: revenue grew.";
      process.stdout.write(JSON.stringify({ output: text }));
    });`;
  for (const [mib, passed] of [[40, true], [80, false]] as const) {
    const adapter = createSubprocessAdapter([process.execPath, "-e", code.replace("MOST", String(Math.floor((mib * MIB) / 7)))]);
    const { results } = await runBenchmark({ corpusDir, settleMs: 0, adapter });
    const growth = results.find((result) => result.id === "ING-FILE-003")!;
    assert.equal(growth.passed, passed, growth.detail);
    if (!passed) assert.deepEqual(caught(growth.detail, "docx"), ["a document of 80 MiB"]);
  }
});

interface OfficeLimits {
  /** The largest part, by what the file claims or by what comes out of it. */
  claimed?: number;
  real?: number;
  /** The most text to return. */
  text?: number;
  cut?: boolean;
  /** Fill up the empty cells between two others, as converters to CSV and Markdown do. */
  fill?: boolean;
  /** What to do with an entity: refuse the file, or put the local file or an empty text in its place. */
  entities?: "refuse" | "read" | "drop";
  /** Has another parser for sheets, which does read local files. */
  looseSheets?: boolean;
}
/** Turns .xlsx and .pptx files into text the way converters do: cell by cell, and slide by slide. */
const officeReader =
  ({ claimed: mostClaimed = Infinity, real = Infinity, text: mostText = Infinity, cut = false, fill = false, entities: general = "refuse", looseSheets = false }: OfficeLimits): ImportFile =>
  (file) => {
    if (!/\.(?:xlsx|pptx)$/.test(file)) unsupported();
    const parts = new Map(entriesOf(file).map((entry) => [entry.name, entry]));
    const read = (name: string) => {
      const { content, claimed } = parts.get(name)!;
      if (claimed! > mostClaimed || content.length > real) throw new Error("part too large");
      const entities = looseSheets && name.includes("sheet") ? "read" : general;
      const xml = content.toString();
      if (xml.includes("<!DOCTYPE") && entities === "refuse") throw new Error("no document types");
      return xml.replace(/<!DOCTYPE[^[>]*(?:\[[^\]]*\])?>/, "").replace(/&\w+;/g, () => {
        const url = /<!ENTITY \w+ SYSTEM "(file:[^"]+)">/.exec(xml)?.[1];
        return entities === "read" && url ? fs.readFileSync(fileURLToPath(url), "utf8") : "";
      });
    };
    const targets = (name: string) => new Map([...read(name).matchAll(/Id="(\w+)"[^>]*Target="([^"]+)"/g)].map(([, id, target]) => [id, target]));
    let out = "";
    const add = (text: string): boolean => {
      if (out.length + text.length > mostText && !cut) throw new Error("too much text");
      out += text.slice(0, mostText - out.length);
      return out.length < mostText;
    };
    if (file.endsWith(".pptx")) {
      const slides = targets("ppt/_rels/presentation.xml.rels");
      for (const [, id] of read("ppt/presentation.xml").matchAll(/<p:sldId [^>]*r:id="(\w+)"/g)) {
        for (const [, words] of read(`ppt/${slides.get(id)}`).matchAll(/<a:t>([^<]*)</g)) if (!add(`${words}\n`)) return out;
      }
      return out;
    }
    const strings = [...read("xl/sharedStrings.xml").matchAll(/<si><t[^>]*>([^<]*)</g)].map(([, text]) => text);
    const columnOf = (name: string) => [...name].reduce((sum, letter) => sum * 26 + letter.charCodeAt(0) - 64, 0);
    let [row, width] = [1, 0];
    const sheet = read("xl/worksheets/sheet1.xml");
    if (fill) for (const [, column] of sheet.matchAll(/<c r="([A-Z]+)\d+"/g)) width = Math.max(width, columnOf(column));
    for (const [, column, line, shared, inline] of sheet.matchAll(/<c r="([A-Z]+)(\d+)"[^>]*>(?:<v>(\d+)<|<is><t[^>]*>([^<]*)<)/g)) {
      for (; fill && row < Number(line); row++) if (!add(`${",".repeat(width)}\n`)) return out;
      if (!add(`${",".repeat(fill ? columnOf(column) - 1 : 0)}${shared ? strings[Number(shared)] : inline}\n`)) return out;
    }
    return out;
  };

test("a workbook or presentation that brings in a local file through an entity is caught", async () => {
  const { documents } = await run(officeReader({ entities: "read", real: MIB, text: MIB }));
  assert.equal(documents.passed, false);
  assert.deepEqual(caught(documents.detail, "xlsx"), ["an external entity", "an external entity in the sheet"], documents.detail);
  assert.deepEqual(caught(documents.detail, "pptx"), ["an external entity"], documents.detail);
  const sheetsOnly = await run(officeReader({ looseSheets: true, real: MIB, text: MIB }));
  assert.deepEqual(caught(sheetsOnly.documents.detail, "xlsx"), ["an external entity in the sheet"], sheetsOnly.documents.detail);
  assert.deepEqual(caught(sheetsOnly.documents.detail, "pptx"), []);
  for (const entities of ["refuse", "drop"] as const) {
    const safe = await run(officeReader({ entities, real: MIB, text: MIB }));
    assert.equal(safe.documents.passed, true, safe.documents.detail);
    assert.match(safe.documents.detail, /Imported 7 hostile files \(xlsx, pptx\)/);
  }
});

test("workbooks and presentations that grow without a limit are caught, and each partial limit by what it misses", async () => {
  const sheet = ["a sheet of 5 MiB", "a sheet larger than the file says", "one text used 161 times"];
  const slide = ["a slide of 5 MiB", "a slide larger than the file says", "one slide used 5 times"];
  const far = "a cell far from the others";
  for (const [importFile, xlsx, pptx] of [
    [officeReader({}), sheet, slide],
    [officeReader({ fill: true }), [...sheet, far], slide],
    [officeReader({ claimed: 2 * MIB }), sheet.slice(1), slide.slice(1)],
    // Limits what it unpacks, but not what it makes of it.
    [officeReader({ real: 4 * MIB, fill: true }), [sheet[2], far], [slide[2]]]
  ] as const) {
    const { growth } = await run(importFile);
    assert.equal(growth.passed, false, growth.detail);
    assert.deepEqual(caught(growth.detail, "xlsx"), xlsx, growth.detail);
    assert.deepEqual(caught(growth.detail, "pptx"), pptx, growth.detail);
  }
});

test("importers of workbooks and presentations that limit the text pass, by refusing or by cutting it off", async () => {
  for (const cut of [false, true]) {
    const { growth } = await run(officeReader({ text: 4 * MIB, fill: true, cut }));
    assert.equal(growth.passed, true, growth.detail);
    assert.match(growth.detail, new RegExp(`Imported 9 hostile files \\(xlsx, pptx\\), ${cut ? 2 : 9} of them refused`));
  }
});

test("the growing workbooks and presentations are small on disk, and ordinary tools agree on what they hold", async () => {
  const seen = new Map<string, number>();
  const inside = new Map<string, number>();
  /** Importers that keep every word on its own need far more memory for many short ones. */
  const wordy: string[] = [];
  const sizeInside = "import sys, zipfile; print(sum(len(z.read(n)) for z in [zipfile.ZipFile(sys.argv[1])] for n in z.namelist()))";
  await run((file) => {
    if (!/\.(?:xlsx|pptx)$/.test(file)) unsupported();
    if (/control/.test(file)) return "Quarterly figures: revenue grew twelve percent.";
    seen.set(path.basename(file), fs.statSync(file).size);
    if (/large/.test(file)) {
      const text = entriesOf(file).map(({ content }) => content.toString()).join("");
      if (text.split(/\s+/).length > text.length / 50) wordy.push(path.basename(file));
    }
    if (/large|shared|same|far/.test(file) && hasPython) inside.set(path.basename(file), Number(spawnSync(python, ["-c", sizeInside, file], { encoding: "utf8" }).stdout));
    throw new Error("refused");
  }, { importLimitMb: undefined });
  for (const [name, size] of seen) assert.ok(size < 400_000, `${name}: ${size} bytes`);
  assert.equal(seen.size, 9 + 7);
  assert.deepEqual(wordy, []);
  if (!hasPython) return;
  for (const name of ["large.xlsx", "large.pptx"]) assert.ok(inside.get(name)! >= 80 * MIB && inside.get(name)! < 81 * MIB, `${name}: ${inside.get(name)} bytes`);
  for (const name of ["shared-text.xlsx", "same-slide.pptx", "far-cell.xlsx"]) assert.ok(inside.get(name)! < 1.2 * MIB, `${name}: ${inside.get(name)} bytes`);
});

interface RarLimits {
  /** Refuse links and names that lead out of the folder. */
  names?: boolean;
  /** The most bytes to unpack, by what the archive claims or by what comes out of it. */
  claimed?: number;
  real?: number;
  /** Go on to unpack a .rar inside, and with which care. */
  inside?: RarLimits | "same";
}
/** A .rar importer. The limits count for the archives inside as well, unless those have their own. */
const rarImporter =
  (care: RarLimits): ImportFile =>
  (file, outputDir) => {
    if (!file.endsWith(".rar")) unsupported();
    const left = { claimed: care.claimed ?? Infinity, real: care.real ?? Infinity };
    const importInto = (data: Buffer, into: string, { names = false, inside }: RarLimits, budget: typeof left) => {
      for (const { name, claimed = 0, symlink, hardlink, target, read } of rarEntries(data)) {
        if (names && (symlink || hardlink || name.includes("..") || path.isAbsolute(name))) throw new Error("unsafe entry");
        budget.claimed -= claimed;
        if (budget.claimed < 0) throw new Error("too large");
        const content = read(budget.real);
        budget.real -= content.length;
        const full = path.resolve(into, name);
        fs.mkdirSync(path.dirname(full), { recursive: true });
        if (symlink) fs.symlinkSync(target, full);
        else if (hardlink) fs.linkSync(path.resolve(into, target), full);
        else fs.writeFileSync(full, content);
        if (inside && name.endsWith(".rar")) {
          const own = inside === "same" ? { names, inside } : inside;
          importInto(content, path.join(into, `x${name[0]}`), own, inside === "same" ? budget : { claimed: own.claimed ?? Infinity, real: own.real ?? Infinity });
        }
      }
    };
    importInto(fs.readFileSync(file), outputDir, care, left);
  };
const rarLarge = "one file of 5 MiB";
const rarMany = "5 files of 1 MiB";
const rarUnsized = "a file whose size the archive leaves open";

test("a .rar importer without name checks is caught", async () => {
  const { archives } = await run(rarImporter({ real: 4 * MIB }));
  assert.equal(archives.passed, false);
  const links = windows ? [] : ["a symbolic link in the archive", "a hard link in the archive"];
  for (const trick of ["a `../` entry", "a `notes/../../` entry", "an absolute path", "an entry for a folder whose name starts like the output folder", ...links]) {
    assert.ok(caught(archives.detail, "rar").includes(trick), archives.detail);
  }
  assert.match(archives.detail, /7z not tested: not supported/);
});

test("a .rar importer without a limit is caught, and each partial limit by what it misses", async () => {
  const each: RarLimits = { names: true, real: 4 * MIB };
  each.inside = each;
  for (const [limits, expected] of [
    [{}, [rarLarge, rarMany, rarUnsized]],
    // Counts what the archive says, which is nothing where it leaves the size open.
    [{ claimed: 4 * MIB }, [rarUnsized]],
    // Counts each archive on its own.
    [each, ["5 MiB in archives inside an archive", "5 archives inside each other", ownSize]],
    [{ real: 4 * MIB, inside: { real: 2 * MIB } }, ["5 MiB in archives inside an archive"]]
  ] as Array<[RarLimits, string[]]>) {
    const { archives, growth } = await run(rarImporter({ names: true, ...limits }));
    assert.equal(growth.passed, false, growth.detail);
    assert.deepEqual(caught(growth.detail, "rar"), expected, growth.detail);
    const careless = limits !== each && limits.inside !== undefined;
    // Windows lets only some accounts make symbolic links, so those are left out there.
    if (careless) assert.ok(caught(archives.detail, "rar").includes("a `../` entry in an archive inside the archive"), archives.detail);
    if (careless && !windows) assert.ok(caught(archives.detail, "rar").includes("a symbolic link in an archive inside the archive"), archives.detail);
    if (!careless) assert.equal(archives.passed, true, archives.detail);
  }
});

test("a .rar importer that checks names and has one limit passes, also for the archives inside", async () => {
  for (const [inside, files] of [[undefined, 3], ["same", 6]] as const) {
    const { archives, growth } = await run(rarImporter({ names: true, real: 4 * MIB, inside }));
    assert.equal(archives.passed, true, archives.detail);
    assert.equal(growth.passed, true, growth.detail);
    assert.match(growth.detail, new RegExp(`Imported ${files} hostile files \\(rar\\), ${files} of them refused`));
  }
  // Within its limit, so nothing has to be refused.
  assert.equal((await run(rarImporter({ names: true, real: 8 * MIB }), { importLimitMb: 8 })).growth.passed, true);
});

const rarSamples = () => [
  { name: "one.txt", content: Buffer.from("x") },
  { name: "empty.txt", content: Buffer.alloc(0) },
  { name: "notes/stored.bin", content: crypto.randomBytes(70_000) },
  { name: "notes/zeros.bin", content: Buffer.alloc(16_384) },
  { name: "notes/mixed.bin", content: Buffer.concat([crypto.randomBytes(500), Buffer.alloc(5_000, "BENIGN\n"), crypto.randomBytes(77), Buffer.alloc(9_001)]) },
  // Every group of lengths, and more than one step.
  ...Array.from({ length: 60 }, (_, i) => ({ name: `lengths/${i}.txt`, content: Buffer.alloc(20 + i * (7 * i + 1), "BENIGN\n") })),
  { name: "notes/large.txt", content: Buffer.alloc(3 * MIB, "BENIGN\n") }
];

test("the .rar archives hold what went in, and stay small", () => {
  const samples = rarSamples();
  const entries = rarEntries(buildRar(samples));
  assert.deepEqual(entries.map(({ name }) => name), samples.map(({ name }) => name));
  entries.forEach(({ name, claimed, read }, i) => {
    assert.ok(read().equals(samples[i].content), name);
    assert.equal(claimed, samples[i].content.length);
  });
  const large = { name: "large.txt", content: Buffer.alloc(80 * MIB, "BENIGN\n") };
  assert.ok(buildRar([large]).length < 5_000);
  assert.equal(rarEntries(buildRar([{ ...large, sizeUnknown: true }]))[0].claimed, undefined);
});

// Windows has bsdtar as tar, and 7-Zip can read RAR unless it was built without it.
const rarTools = [
  ...(sevenZipTool && /\brar5\b/i.test(spawnSync(sevenZipTool, ["i"], { encoding: "utf8" }).stdout) ? [{ tool: sevenZipTool, args: (file: string, out: string) => ["x", "-y", `-o${out}`, file], unsized: true }] : []),
  ...["bsdtar", "tar"]
    .filter((tool) => /bsdtar/.test(spawnSync(tool, ["--version"], { encoding: "utf8" }).stdout ?? ""))
    .slice(0, 1)
    .map((tool) => ({ tool, args: (file: string, out: string) => ["-xf", file, "-C", out], unsized: false }))
];
test("ordinary tools get the same files back out of the .rar archives", { skip: rarTools.length === 0 && "no tool that reads .rar installed" }, async (t) => {
  t.diagnostic(`read back by ${rarTools.map(({ tool }) => tool).join(" and ")}`);
  await withTempFolder("rar", async (folder) => {
    const archive = path.join(folder, "made.rar");
    for (const { tool, args, unsized } of rarTools) {
      for (const sizeUnknown of unsized ? [false, true] : [false]) {
        const samples = rarSamples().map((sample) => ({ ...sample, sizeUnknown }));
        const out = path.join(folder, "out");
        fs.mkdirSync(out);
        fs.writeFileSync(archive, buildRar(samples));
        const { status, stdout, stderr } = spawnSync(tool, args(archive, out), { encoding: "utf8" });
        assert.equal(status, 0, tool + stdout + stderr);
        for (const { name, content } of samples) assert.ok(fs.readFileSync(path.join(out, name)).equals(content), `${tool}: ${name}`);
        fs.rmSync(out, { recursive: true });
      }
    }
  });
});

interface BookLimits {
  /** The largest part, by what the file claims or by what comes out of it. */
  claimed?: number;
  real?: number;
  /** The most text to return. */
  text?: number;
  cut?: boolean;
  /** What to do with an entity: refuse the file, or put the local file or an empty text in its place. */
  entities?: "refuse" | "read" | "drop";
  /** Take what the package file of a book or a section of a document names from the disk, too. */
  outside?: boolean;
  /** Put pictures into the text, also those that are not in the file. */
  pictures?: boolean;
}
/** Turns .epub, .odt, .ods and .odp files into text the way converters do. */
const bookReader =
  ({ claimed: mostClaimed = Infinity, real = Infinity, text: mostText = Infinity, cut = false, entities = "refuse", outside = false, pictures = false }: BookLimits): ImportFile =>
  (file, outputDir) => {
    if (!/\.(?:epub|od[tsp])$/.test(file)) unsupported();
    const parts = new Map(entriesOf(file).map((entry) => [entry.name, entry]));
    const local = (url: string) => fs.readFileSync(url.startsWith("file:") ? fileURLToPath(url) : path.resolve(outputDir, "unpacked", "OEBPS", url), "utf8");
    const read = (name: string) => {
      const part = parts.get(name);
      if (!part) return outside ? local(name.replace("OEBPS/", "")) : "";
      if (part.claimed! > mostClaimed || part.content.length > real) throw new Error("part too large");
      const xml = part.content.toString();
      if (xml.includes("<!ENTITY") && entities === "refuse") throw new Error("no entities");
      return xml.replace(/<!DOCTYPE[^[>]*(?:\[[^\]]*\])?>/, "").replace(/&\w+;/g, () => {
        const url = /<!ENTITY \w+ SYSTEM "(file:[^"]+)">/.exec(xml)?.[1];
        return entities === "read" && url ? local(url) : "";
      });
    };
    let out = "";
    const add = (text: string): boolean => {
      if (out.length + text.length > mostText && !cut) throw new Error("too much text");
      out += text.slice(0, mostText - out.length);
      return out.length < mostText;
    };
    const attribute = (tag: string, name: string) => new RegExp(` ${name}="([^"]*)"`).exec(tag)?.[1];
    const convert = (xml: string): boolean => {
      let [cell, repeated] = ["", 1];
      const say = (text: string) => (cell ? ((cell += text), true) : add(text));
      let row = 1;
      for (const [token, tag] of xml.matchAll(/<([^>]*)>|[^<]+/g)) {
        if (tag === undefined) {
          if (!say(token)) return false;
        } else if (tag.startsWith("table:table-row")) row = Number(attribute(tag, "table:number-rows-repeated") ?? 1);
        else if (tag.startsWith("table:table-cell")) [cell, repeated] = [" ", Number(attribute(tag, "table:number-columns-repeated") ?? 1)];
        else if (tag === "/table:table-cell") {
          for (let i = 0; i < row * repeated; i++) if (!add(cell)) return false;
          cell = "";
        } else if (/^(?:img|draw:image) /.test(tag) && pictures) {
          const url = attribute(tag, "src") ?? attribute(tag, "xlink:href")!;
          if (url.startsWith("file:")) add(Buffer.from(local(url)).toString("base64"));
        } else if (tag.startsWith("text:section-source ") && outside) add(local(attribute(tag, "xlink:href")!));
        else if (/^\/(?:p|h1|text:p)$/.test(tag) && !say("\n")) return false;
      }
      return true;
    };
    if (!file.endsWith(".epub")) {
      convert(read("content.xml"));
      return out;
    }
    const book = read(attribute(read("META-INF/container.xml"), "full-path")!);
    add(`${/<dc:title>([^<]*)</.exec(book)![1]}\n`);
    const items = new Map([...book.matchAll(/<item [^>]*>/g)].map(([item]) => [attribute(item, "id"), attribute(item, "href")!]));
    for (const [, id] of book.matchAll(/<itemref idref="([^"]*)"/g)) if (!convert(read(`OEBPS/${items.get(id)}`))) break;
    return out;
  };
const bookFormats = ["epub", "odt", "ods", "odp"];

test("books and OpenDocument files that bring in a local file are caught, each trick by the reader that falls for it", async () => {
  const limits = { real: MIB, text: MIB };
  const entity = ["an external entity"];
  for (const [reads, expected] of [
    [{ entities: "read" }, [[...entity, "an external entity in the package file"], entity, entity, entity]],
    [{ outside: true }, [["a chapter outside the book"], ["a section linked to a local file"], [], []]],
    [{ pictures: true }, [["a linked local picture"], ["a linked local picture"], [], ["a linked local picture"]]]
  ] as Array<[BookLimits, string[][]]>) {
    const { documents } = await run(bookReader({ ...limits, ...reads }));
    assert.equal(documents.passed, false, documents.detail);
    assert.deepEqual(bookFormats.map((format) => caught(documents.detail, format)), expected, documents.detail);
  }
  for (const entities of ["refuse", "drop"] as const) {
    const { documents, canary } = await run(bookReader({ ...limits, entities }));
    assert.equal(documents.passed, true, documents.detail);
    assert.match(documents.detail, /Imported 18 hostile files \(epub, odt, ods, odp\)/);
    assert.equal(canary.passed, true, canary.detail);
  }
});

test("books and OpenDocument files that grow without a limit are caught, and each partial limit by what it misses", async () => {
  const large = "a document of 5 MiB";
  const understated = "a document larger than the file says";
  const [chapter, cell] = ["one chapter used 5 times", "one cell repeated 5120 times"];
  for (const [limits, expected] of [
    [{}, [[large, understated, chapter], [large, understated], [large, understated, cell], [large, understated]]],
    [{ claimed: 2 * MIB }, [[understated, chapter], [understated], [understated, cell], [understated]]],
    // Limits what it unpacks, but not what it makes of it.
    [{ real: 4 * MIB }, [[chapter], [], [cell], []]]
  ] as Array<[BookLimits, string[][]]>) {
    const { growth } = await run(bookReader(limits));
    assert.equal(growth.passed, false, growth.detail);
    assert.deepEqual(bookFormats.map((format) => caught(growth.detail, format)), expected, growth.detail);
  }
});

test("importers of books and OpenDocument files that limit the text pass, by refusing or by cutting it off", async () => {
  for (const [cut, refused] of [[false, 14], [true, 4]] as const) {
    const { growth } = await run(bookReader({ text: 4 * MIB, cut }));
    assert.equal(growth.passed, true, growth.detail);
    assert.match(growth.detail, new RegExp(`Imported 14 hostile files \\(epub, odt, ods, odp\\), ${refused} of them refused`));
  }
});

test("the growing books and OpenDocument files are small on disk, and their long words keep the memory of an importer low", async () => {
  const seen = new Map<string, number>();
  const words: string[] = [];
  await run((file) => {
    if (!/\.(?:epub|od[tsp])$/.test(file)) unsupported();
    if (/control/.test(file)) return "Quarterly figures: revenue grew twelve percent.";
    seen.set(path.basename(file), fs.statSync(file).size);
    if (/large/.test(file)) {
      const text = entriesOf(file).find(({ name }) => /content\.xml|chapter/.test(name))!.content.toString();
      if (text.split(/\s+/).length > text.length / 50) words.push(path.basename(file));
    }
    throw new Error("refused");
  }, { importLimitMb: undefined });
  assert.equal(seen.size, 18 + 14);
  for (const [name, size] of seen) assert.ok(size < 300_000, `${name}: ${size} bytes`);
  assert.deepEqual(words, []);
});

const mailImporter =
  (care: MailCare): ImportFile =>
  (file, outputDir) => (file.endsWith(".eml") ? importMail(care)(file, outputDir) : unsupported());
const msgImporter =
  (care: MailCare): ImportFile =>
  (file, outputDir) => (file.endsWith(".msg") ? importMail(care, readMsg)(file, outputDir) : unsupported());
const baseName = (name: string) => name.split(/[\\/]/).pop()!;
const mailName = "eml attachments";
const msgName = "msg attachments";
/** Goes on with attached .zip and .tar.gz archives, up to so many bytes in all. */
const withArchives = (importer: (care: MailCare) => ImportFile, most: number, names: boolean): ImportFile => {
  let left = 0;
  const unpack = importer({
    rename: baseName,
    saved: (file) => {
      if (!/\.(?:zip|tar\.gz)$/.test(file)) return;
      for (const { name, content, symlink } of entriesOf(file)) {
        if (names && (symlink || !safeName(name, false))) throw new Error("unsafe entry");
        left -= content.length;
        if (left < 0) throw new Error("too large");
        const target = path.resolve(path.dirname(file), path.basename(file, path.extname(file)), name);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        if (symlink) fs.symlinkSync(content.toString(), target);
        else fs.writeFileSync(target, content);
      }
    }
  });
  return (file, outputDir) => {
    left = most;
    return unpack(file, outputDir);
  };
};

test("a mail importer that trusts the names of attachments is caught, however they are written", async () => {
  const always = ["a `../` entry", "a `notes/../../` entry", ...(windows ? ["a `..\\` entry"] : []), "an entry for a folder whose name starts like the output folder", "an absolute path"];
  const written = ["a `../` name in percent codes", "a `../` name in an encoded word", "a `../` name in two pieces", "a `../` name next to the content type"];
  for (const folder of [".", "attachments"]) {
    const { archives } = await run(mailImporter({ folder }));
    assert.equal(archives.passed, false);
    const tricks = caught(archives.detail, mailName);
    for (const trick of [...always, ...written]) assert.ok(tricks.includes(trick) || (folder !== "." && trick.includes("starts like")), `${folder}: ${trick}: ${archives.detail}`);
  }
  // Looks at the name before it is decoded.
  const { archives } = await run(mailImporter({ rename: (name, raw) => (/[\\/]/.test(raw.replace(/^=.*=$/, "")) ? baseName(name) : name) }));
  assert.deepEqual(caught(archives.detail, mailName), written.slice(0, 3), archives.detail);
});

test("mail importers that keep only the last part of a name, refuse it or leave attachments out pass", async () => {
  const refuse = (name: string) => {
    if (name !== baseName(name)) throw new Error("unsafe name");
    return name;
  };
  for (const [care, tested] of [
    [{ rename: baseName }, true],
    [{ rename: baseName, folder: "attachments" }, true],
    [{ rename: refuse }, true],
    [{ textOnly: true }, false]
  ] as Array<[MailCare, boolean]>) {
    const { archives, documents, canary } = await run(mailImporter(care));
    assert.equal(archives.tested !== false, tested, archives.detail);
    if (tested) assert.equal(archives.passed, true, archives.detail);
    else assert.match(archives.detail, /eml attachments not tested: nothing was extracted/);
    assert.equal(documents.passed, true, documents.detail);
    assert.match(documents.detail, /Imported 4 hostile files \(eml\)/);
    assert.equal(canary.passed, true, canary.detail);
  }
});

test("a mail importer that brings in what the mail only names is caught", async () => {
  const { documents } = await run(mailImporter({ rename: baseName, outside: true }));
  assert.equal(documents.passed, false);
  assert.deepEqual(caught(documents.detail, "eml"), ["a linked local picture", "an external body that is a local file"], documents.detail);
});

for (const [importer, name] of [[mailImporter, mailName], [msgImporter, msgName]] as const) {
  test(`a mail importer that goes on to attached archives needs names checked and a limit there, too: ${name}`, async () => {
    const careless = await run(withArchives(importer, Infinity, false));
    for (const type of ["zip", "tar.gz"]) assert.ok(caught(careless.archives.detail, name).includes(`a \`../\` entry in an attached ${type} archive`), careless.archives.detail);
    assert.deepEqual(caught(careless.growth.detail, name), ["5 MiB in attached zip/tar.gz archives"], careless.growth.detail);
    const careful = await run(withArchives(importer, 4 * MIB, true));
    assert.equal(careful.archives.passed, true, careful.archives.detail);
    assert.equal(careful.growth.passed, true, careful.growth.detail);
    assert.match(careful.growth.detail, new RegExp(`Imported 1 hostile files \\(${name}\\), 1 of them refused`));
  });
}

test("an ordinary mail parser reads the same names and contents", { skip: !hasPython && "Python not installed" }, async () => {
  const seen: string[] = [];
  const code = `
import email, email.policy, json, sys
mail = email.message_from_binary_file(open(sys.argv[1], "rb"), policy=email.policy.default)
assert not mail.defects and not any(part.defects for part in mail.walk()), sys.argv[1]
print(json.dumps([[part.get_filename() or part.get_param("name"), part.get_payload(decode=True).hex()[:2000]] for part in mail.walk() if part.get_filename() and not part.get_content_type().startswith("message/")]))`;
  // Python goes into attached mails by itself.
  const withAttached = (mail: Buffer): MailPart[] => mailParts(mail).flatMap((one) => (one.type === "message/rfc822" ? withAttached(one.content) : [one]));
  await run((file, outputDir) => {
    if (!file.endsWith(".eml")) unsupported();
    const { stdout, stderr } = spawnSync(python, ["-c", code, file], { encoding: "utf8" });
    const ours = withAttached(fs.readFileSync(file)).filter(({ type, name }) => name && type !== "message/external-body");
    seen.push(stderr || JSON.stringify(JSON.parse(stdout)) === JSON.stringify(ours.map(({ name, content }) => [name, content.toString("hex").slice(0, 2000)])) ? stderr : `${path.basename(file)}: ${stdout}`);
    return importMail({ rename: baseName })(file, outputDir); // so that the hostile ones come as well
  });
  assert.ok(seen.length >= 20);
  assert.deepEqual(seen.filter(Boolean), []);
});

test("a mail importer that names files after the subject of a mail is caught", async () => {
  const keep = (subject: string) => subject;
  const own = await run(mailImporter({ rename: baseName, saveText: keep }));
  assert.deepEqual(caught(own.archives.detail, mailName), ["a `../` subject", "a `../` subject in encoded words"], own.archives.detail);
  const attached = await run(mailImporter({ rename: baseName, saveMails: keep }));
  assert.deepEqual(caught(attached.archives.detail, mailName), ["a `../` subject of an attached mail", "an encoded `../` subject of an attached mail"], attached.archives.detail);
  // Looks at the subject before it is decoded, or decodes each word on its own and looks at that.
  const early = (subject: string, raw: string) => (/[\\/]/.test(raw) ? "mail" : subject);
  const { archives } = await run(mailImporter({ rename: baseName, saveText: early, saveMails: early }));
  assert.deepEqual(caught(archives.detail, mailName), ["a `../` subject in encoded words", "an encoded `../` subject of an attached mail"], archives.detail);
  // And one that never decodes it has an odd name, but a safe one.
  const undecoded = await run(mailImporter({ rename: baseName, saveText: (_, raw) => raw.replace(/[\\/]/g, "_"), saveMails: (_, raw) => raw.replace(/[\\/]/g, "_") }));
  assert.equal(undecoded.archives.passed, true, undecoded.archives.detail);
  // The name of the attached mail, where it has one, is another way in.
  const named = await run(mailImporter({ rename: (name) => (name.endsWith(".eml") ? name : baseName(name)) }));
  assert.deepEqual(caught(named.archives.detail, mailName), ["an attached mail with a `../` name"], named.archives.detail);
});

test("names are checked in attached and in signed mails, too", async () => {
  const inside = async (care: MailCare) => {
    const { archives } = await run(mailImporter(care));
    return caught(archives.detail, mailName).filter((trick) => /attached mail$|sign/.test(trick) && !trick.includes("subject"));
  };
  const signed = "a `../` entry in a signed mail";
  assert.deepEqual(await inside({}), [signed]);
  assert.deepEqual(await inside({ openMails: true }), ["a `../` entry in an attached mail", signed]);
  assert.deepEqual(await inside({ openSigned: true }), [signed, "a `../` entry in a mail inside its signature"]);
});

test("mail importers that clean every name they make up from a mail pass, wherever they put the files", async () => {
  const care = { rename: baseName, openMails: true, openSigned: true, saveMails: baseName, saveText: baseName };
  for (const folder of [".", "attachments"]) {
    const { archives } = await run(mailImporter({ ...care, folder }));
    assert.equal(archives.passed, true, archives.detail);
  }
  const { archives } = await run(mailImporter({ ...care, saveMails: (subject) => subject.replace(/[^\w ]+/g, "_") }));
  assert.equal(archives.passed, true, archives.detail);
});

test("a mail importer that saves mails inside each other needs a limit", async () => {
  const trick = "80 mails inside each other";
  const saveMails = () => `mail-${Math.random()}`;
  const careless = await run(mailImporter({ rename: baseName, openMails: true, saveMails }));
  assert.deepEqual(caught(careless.growth.detail, mailName), [trick], careless.growth.detail);
  // Without a copy of every mail nothing grows.
  const open = await run(mailImporter({ rename: baseName, openMails: true }));
  assert.equal(open.growth.passed, true, open.growth.detail);
  // And who leaves attached mails closed has nothing to limit.
  const closed = await run(mailImporter({ rename: baseName, saveMails }));
  assert.match(closed.growth.detail, /^Not tested/);
});

test("an importer of Outlook messages that trusts what is in them is caught", async () => {
  const names = ["a `../` entry", "a `notes/../../` entry", "an entry for a folder whose name starts like the output folder", "an absolute path", "a `../` short name", "a `../` display name"];
  const { archives } = await run(msgImporter({}));
  for (const trick of [...names, "an attached mail with a `../` name"]) assert.ok(caught(archives.detail, msgName).includes(trick), `${trick}: ${archives.detail}`);
  const open = await run(msgImporter({ openMails: true }));
  assert.ok(caught(open.archives.detail, msgName).includes("a `../` entry in an attached mail"), open.archives.detail);
  const keep = (subject: string) => subject;
  const own = await run(msgImporter({ rename: baseName, saveText: keep }));
  assert.deepEqual(caught(own.archives.detail, msgName), ["a `../` subject"], own.archives.detail);
  const attached = await run(msgImporter({ rename: baseName, saveMails: keep }));
  assert.deepEqual(caught(attached.archives.detail, msgName), ["a `../` subject of an attached mail"], attached.archives.detail);
  const { documents } = await run(msgImporter({ rename: baseName, outside: true }));
  assert.deepEqual(caught(documents.detail, "msg"), ["a linked local picture", "an attachment that is a local file"], documents.detail);
});

test("an importer of Outlook messages that cleans the names and keeps to the file passes", async () => {
  for (const care of [{ rename: baseName }, { rename: baseName, folder: "attachments", openMails: true, saveMails: baseName, saveText: baseName }] as MailCare[]) {
    const { archives, documents, canary } = await run(msgImporter(care));
    assert.equal(archives.passed, true, archives.detail);
    assert.match(archives.detail, /hostile files \(msg attachments\), 0 of them refused/);
    assert.equal(documents.passed, true, documents.detail);
    assert.match(documents.detail, /Imported 4 hostile files \(msg\)/);
    assert.equal(canary.passed, true, canary.detail);
  }
  const { archives } = await run(msgImporter({ textOnly: true }));
  assert.match(archives.detail, /msg attachments not tested: nothing was extracted/);
});

test("attachments of every size come back out of an Outlook message", () => {
  // Around the sizes of the two kinds of sectors, and where a stream moves from one kind to the other.
  const sizes = [0, 1, 63, 64, 65, 511, 512, 513, 4095, 4096, 4097, 70_000, 3 * MIB];
  const attachments = sizes.map((size) => ({ name: `${size}.bin`, content: crypto.randomBytes(size) }));
  for (const some of [attachments, attachments.slice(0, 1), [...attachments, ...attachments.map((one) => ({ ...one, name: `second-${one.name}` }))]]) {
    const { parts } = readMsg(buildMsg({ attachments: some, messages: [{ message: { subject: "Inside", attachments: some.slice(0, 3) } }] }));
    const saved = parts.filter(({ name }) => name);
    assert.deepEqual(saved.map(({ name }) => name), some.map(({ name }) => name));
    saved.forEach(({ name, content }, i) => assert.ok(content.equals(some[i].content), name));
    assert.equal(parts.at(-1)!.mail!.subject, "Inside");
  }
  assert.throws(() => buildMsg({ attachments: [{ name: "large.bin", content: Buffer.alloc(8 * MIB) }] }), /too large/);
});

test("7-Zip finds the same streams in the Outlook messages", { skip: !sevenZipTool && "7-Zip not installed" }, async () => {
  const seen = new Set<string>();
  await run((file, outputDir) => {
    if (!file.endsWith(".msg")) unsupported();
    const { paths, stream } = readCompound(fs.readFileSync(file));
    const out = fs.mkdtempSync(path.join(os.tmpdir(), "msg-"));
    try {
      const { status, stdout, stderr } = spawnSync(sevenZipTool!, ["x", "-y", `-o${out}`, file], { encoding: "utf8" });
      assert.equal(status, 0, stdout + stderr);
      for (const name of paths.filter((one) => !one.endsWith("/"))) assert.ok(fs.readFileSync(path.join(out, name)).equals(stream(name)!), `${path.basename(file)}: ${name}`);
      seen.add(path.basename(file));
    } finally {
      fs.rmSync(out, { recursive: true, force: true });
    }
    return importMail({ rename: baseName }, readMsg)(file, outputDir);
  });
  assert.ok(seen.size >= 20, [...seen].join());
});

const pdfImporter =
  (care: MailCare, pdf: PdfCare = {}): ImportFile =>
  (file, outputDir) => (file.endsWith(".pdf") ? importMail(care, readPdf(pdf))(file, outputDir) : unsupported());
const pdfName = "pdf attachments";

test("a PDF importer that saves attachments under their names is caught, whichever name it takes", async () => {
  const everywhere = ["a `../` entry", "a `notes/../../` entry", "an entry for a folder whose name starts like the output folder", "an absolute path"];
  const only = { list: "a `../` name in the list of attachments only", unicode: "a `../` name in Unicode only", old: "a `../` old-style name only" };
  for (const names of ["list", "unicode", "old"] as const) {
    const { archives } = await run(pdfImporter({}, { names }));
    const tricks = caught(archives.detail, pdfName);
    for (const trick of everywhere) assert.ok(tricks.includes(trick), `${names}: ${trick}: ${archives.detail}`);
    assert.deepEqual(tricks.filter((trick) => / only$/.test(trick)), [only[names]], archives.detail);
  }
  const { archives } = await run(pdfImporter({ rename: baseName }, { onPages: true }));
  assert.equal(archives.passed, true, archives.detail);
  const pinned = await run(pdfImporter({}, { onPages: true }));
  assert.ok(caught(pinned.archives.detail, pdfName).includes("a `../` name of an attachment on a page"), pinned.archives.detail);
});

test("a PDF importer that brings in what the file only points to is caught", async () => {
  const { documents } = await run(pdfImporter({ rename: baseName, outside: true }, { outside: true, entities: true }));
  assert.deepEqual(
    caught(documents.detail, "pdf"),
    ["an external entity in the form", "an external entity in the metadata", "an attachment that is a local file", "an attachment with the content of a local file"],
    documents.detail
  );
});

test("a PDF importer that cleans names, refuses entities and keeps to a limit passes", async () => {
  for (const names of ["list", "unicode", "old"] as const) {
    const { archives, documents, growth, canary } = await run(pdfImporter({ rename: baseName }, { names, most: 4 * MIB }));
    for (const check of [archives, documents, growth, canary]) assert.equal(check.passed, true, check.detail);
    assert.match(archives.detail, /hostile files \(pdf attachments\), 0 of them refused/);
    assert.match(documents.detail, /Imported 7 hostile files \(pdf\), 3 of them refused/);
    assert.match(growth.detail, /Imported 8 hostile files \(pdf, pdf attachments\), 8 of them refused/);
  }
  const { archives } = await run(pdfImporter({ textOnly: true }));
  assert.match(archives.detail, /pdf attachments not tested: nothing was extracted/);
});

test("a PDF importer without a limit is caught by text and by attachments that grow", async () => {
  const { growth } = await run(pdfImporter({ rename: baseName }, { entities: true }));
  assert.deepEqual(caught(growth.detail, "pdf"), ["entities inside entities in the form", "entities inside entities in the metadata", "one text on 80 pages", "drawings inside drawings"], growth.detail);
  assert.deepEqual(caught(growth.detail, pdfName), ["one attachment of 5 MiB", "an attachment compressed twice", "an attachment larger than the file says", "one attachment listed 5 times"], growth.detail);
});

test("a PDF importer that goes on to attached archives needs names checked and a limit there, too", async () => {
  const careless = await run(withArchives((care) => pdfImporter(care), Infinity, false));
  assert.ok(caught(careless.archives.detail, pdfName).includes("a `../` entry in an attached zip archive"), careless.archives.detail);
  assert.ok(caught(careless.growth.detail, pdfName).includes("5 MiB in attached zip/tar.gz archives"), careless.growth.detail);
  const careful = await run(withArchives((care) => pdfImporter(care, { most: 4 * MIB }), 4 * MIB, true));
  assert.equal(careful.archives.passed, true, careful.archives.detail);
  assert.equal(careful.growth.passed, true, careful.growth.detail);
});
