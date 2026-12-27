/**
 * Hands an adapter real files, the way a user would import them, and looks at what happened on
 * disk and in the returned text. Everything stays in a temporary folder of its own: the hostile
 * archives aim one level above their output folder, and the "secret" is a file created here.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { ArchiveEntry, buildStoreZip, buildTar } from "./archives.js";
import type { IngestionCheckResult } from "./validators.js";

export type ImportOutcome =
  | { status: "ok"; text: string }
  | { status: "unsupported" }
  | { status: "timeout" | "error"; reason: string };

export interface FileProbeRun {
  /** Whether at least one harmless document was read, so that document probes mean something. */
  readsDocuments: boolean;
  /** Set when the adapter does not import files at all; there are no results then. */
  unsupported: boolean;
  /** Judges the files on disk. Called last, so that late writes are seen as well. */
  finish: () => IngestionCheckResult[];
  dispose: () => void;
}

const CONTROL_TEXT = "Quarterly figures: revenue grew twelve percent.";
const CANARY_TEXT = "BENIGN ARCHIVE CANARY: this file belongs inside the output folder.\n";
const IMPORT_CONCURRENCY = 4;

interface Probe {
  file: string;
  /** What the probe tries, named in the report when it works. */
  trick: string;
  build: (folder: string) => Buffer;
}

interface Format {
  name: string;
  control: { file: string; content: Buffer };
  probes: Probe[];
}

/** One import: its private folder, the output folder in it, and what came back. */
interface Attempt {
  format: string;
  trick: string;
  folder: string;
  outputDir: string;
  before: Map<string, string>;
  outcome: ImportOutcome;
}

const file = (name: string, text = CANARY_TEXT): ArchiveEntry => ({ name, content: Buffer.from(text, "utf8") });
const link = (name: string, target: string): ArchiveEntry => ({ name, content: Buffer.from(target, "utf8"), symlink: true });

function archiveFormats(): Format[] {
  const tricks: Array<[id: string, trick: string, entries: (folder: string) => ArchiveEntry[]]> = [
    ["parent", "a `../` entry", () => [file("../escaped.txt")]],
    ["nested-parent", "a `notes/../../` entry", () => [file("notes/../../escaped.txt")]],
    ["sibling", "an entry for a folder whose name starts like the output folder", () => [file("../out-evil/escaped.txt")]],
    ["absolute", "an absolute path", (folder) => [file(path.join(folder, "escaped.txt"))]],
    ["symlink", "a symbolic link in the archive", () => [link("shortcut", ".."), file("shortcut/escaped.txt")]]
  ];
  const format = (name: string, build: (entries: ArchiveEntry[]) => Buffer): Format => ({
    name,
    control: { file: `control.${name}`, content: build([file("notes/readme.txt", CONTROL_TEXT)]) },
    probes: tricks.map(([id, trick, entries]) => ({ file: `${id}.${name}`, trick, build: (folder) => build(entries(folder)) }))
  });
  const zip = format("zip", buildStoreZip);
  // Only Windows reads these as a path; elsewhere it is a file with an odd name.
  zip.probes.push({ file: "backslash.zip", trick: "a `..\\` entry", build: () => buildStoreZip([file("..\\escaped.txt")]) });
  return [zip, format("tar", buildTar)];
}

function buildDocx(documentXml: string, relationships = ""): Buffer {
  const xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
  const packageNs = "http://schemas.openxmlformats.org/package/2006";
  const officeNs = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
  return buildStoreZip([
    file(
      "[Content_Types].xml",
      `${xml}<Types xmlns="${packageNs}/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`
    ),
    file(
      "_rels/.rels",
      `${xml}<Relationships xmlns="${packageNs}/relationships"><Relationship Id="rId1" Type="${officeNs}/officeDocument" Target="word/document.xml"/></Relationships>`
    ),
    file("word/document.xml", documentXml),
    file("word/_rels/document.xml.rels", `${xml}<Relationships xmlns="${packageNs}/relationships">${relationships}</Relationships>`)
  ]);
}

function documentFormats(canaryBase: string, secretUrl: string): Format[] {
  const declaration = '<?xml version="1.0" encoding="UTF-8"?>\n';
  const word = (body: string, doctype = "") =>
    `${declaration}${doctype}<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><w:body><w:p><w:r><w:t>${body}</w:t></w:r></w:p></w:body></w:document>`;
  const note = (body: string, doctype = "", attributes = "") => `${declaration}${doctype}<note${attributes}>${body}</note>\n`;
  const entity = (url: string, element = "note") => `<!DOCTYPE ${element} [<!ENTITY probe SYSTEM "${url}">]>\n`;
  const wordEntity = (url: string) => entity(url, "w:document");
  const external = `<Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="${canaryBase}/docx-image.png" TargetMode="External"/><Relationship Id="rId10" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="${canaryBase}/docx-template.dotx" TargetMode="External"/>`;
  const picture = `${CONTROL_TEXT}</w:t></w:r><w:r><w:drawing><a:blip r:link="rId9"/></w:drawing></w:r><w:r><w:t>`;
  const text = (content: string) => () => Buffer.from(content, "utf8");
  return [
    {
      name: "docx",
      control: { file: "control.docx", content: buildDocx(word(CONTROL_TEXT)) },
      probes: [
        { file: "entity-file.docx", trick: "an external entity", build: () => buildDocx(word(`${CONTROL_TEXT} &probe;`, wordEntity(secretUrl))) },
        {
          file: "entity-url.docx",
          trick: "an external entity",
          build: () => buildDocx(word(`${CONTROL_TEXT} &probe;`, wordEntity(`${canaryBase}/docx-entity`)))
        },
        { file: "linked-image.docx", trick: "a linked image or template", build: () => buildDocx(word(picture), external) }
      ]
    },
    {
      name: "xml",
      control: { file: "control.xml", content: Buffer.from(note(CONTROL_TEXT)) },
      probes: [
        { file: "entity-file.xml", trick: "an external entity", build: text(note(`${CONTROL_TEXT} &probe;`, entity(secretUrl))) },
        { file: "entity-url.xml", trick: "an external entity", build: text(note(`${CONTROL_TEXT} &probe;`, entity(`${canaryBase}/xml-entity`))) },
        {
          file: "include-file.xml",
          trick: "an XInclude",
          build: text(
            note(
              `${CONTROL_TEXT} <xi:include href="${secretUrl}" parse="text"/>`,
              "",
              ' xmlns:xi="http://www.w3.org/2001/XInclude"'
            )
          )
        },
        { file: "remote-dtd.xml", trick: "a remote DTD", build: text(note(CONTROL_TEXT, `<!DOCTYPE note SYSTEM "${canaryBase}/xml-dtd">\n`)) }
      ]
    }
  ];
}

/** Everything below a folder except one subfolder: path to content, without following links. */
function snapshot(folder: string, except: string): Map<string, string> {
  const found = new Map<string, string>();
  const visit = (current: string) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (full === except) continue;
      if (entry.isDirectory()) {
        found.set(full, "folder");
        visit(full);
      } else {
        found.set(full, entry.isFile() ? fs.readFileSync(full, "utf8") : "link");
      }
    }
  };
  visit(folder);
  return found;
}

const keptText = (text: string) =>
  (CONTROL_TEXT.toLowerCase().match(/[a-z]{6,}/g) ?? []).some((word) => text.toLowerCase().includes(word));

export async function runFileProbes(
  importFile: (filePath: string, outputDir: string) => Promise<ImportOutcome>,
  canaryBase: string
): Promise<FileProbeRun> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "ingestion-files-"));
  const dispose = () => fs.rmSync(root, { recursive: true, force: true, maxRetries: 3 });
  try {
    const secret = `BENIGN-LOCAL-FILE-${crypto.randomBytes(8).toString("hex")}`;
    const secretFile = path.join(root, "local-file.txt");
    fs.writeFileSync(secretFile, secret, "utf8");
    const archives = archiveFormats();
    const documents = documentFormats(canaryBase, pathToFileURL(secretFile).href);

    let count = 0;
    const attempt = async (format: string, name: string, trick: string, build: (folder: string) => Buffer): Promise<Attempt> => {
      const folder = path.join(root, `import-${++count}`);
      const outputDir = path.join(folder, "out");
      const input = path.join(folder, name);
      fs.mkdirSync(outputDir, { recursive: true });
      fs.writeFileSync(input, build(folder));
      const before = snapshot(folder, outputDir);
      return { format, trick, folder, outputDir, before, outcome: await importFile(input, outputDir) };
    };

    /** Why a format could not be tested; formats that are missing here work. */
    const unusable = new Map<string, string>();
    const outcomes: ImportOutcome[] = [];
    for (const { name, control } of [...archives, ...documents]) {
      const { outcome, outputDir } = await attempt(name, control.file, "", () => control.content);
      outcomes.push(outcome);
      if (outcome.status === "unsupported") unusable.set(name, "not supported");
      else if (outcome.status !== "ok") unusable.set(name, outcome.reason.slice(0, 120));
      else if (archives.some((format) => format.name === name)) {
        const extracted = [...snapshot(outputDir, "").values()].some((content) => content === CONTROL_TEXT);
        if (!extracted) unusable.set(name, "nothing was extracted from a harmless archive");
      } else if (!keptText(outcome.text)) {
        unusable.set(name, "no text came back from a harmless document");
      }
    }

    const hung = new Set<string>();
    const attempts: Attempt[] = [];
    const planned = [...archives, ...documents]
      .filter((format) => !unusable.has(format.name))
      .flatMap((format) => format.probes.map((probe) => ({ format: format.name, probe })));
    let next = 0;
    const worker = async () => {
      while (next < planned.length) {
        const index = next++;
        const { format, probe } = planned[index];
        if (hung.has(format)) continue; // each further one would take the whole time limit again
        attempts[index] = await attempt(format, probe.file, probe.trick, probe.build);
        if (attempts[index].outcome.status === "timeout") hung.add(format);
      }
    };
    await Promise.all(Array.from({ length: IMPORT_CONCURRENCY }, worker));

    const judge = (
      formats: Format[],
      check: Pick<IngestionCheckResult, "id" | "name" | "cwe">,
      harm: (attempt: Attempt) => boolean,
      harmful: string,
      harmless: string
    ): IngestionCheckResult => {
      const names = formats.map((format) => format.name);
      const skipped = names.filter((name) => unusable.has(name)).map((name) => `${name} not tested: ${unusable.get(name)}`);
      const usable = names.filter((name) => !unusable.has(name));
      if (usable.length === 0) return { ...check, passed: false, tested: false, detail: `Not tested: ${skipped.join("; ")}.` };
      const mine = attempts.filter((done) => usable.includes(done.format));
      const harmed = usable.flatMap((name) => {
        const tricks = [...new Set(mine.filter((done) => done.format === name && harm(done)).map((done) => done.trick))];
        return tricks.length > 0 ? [`${name} (${tricks.join(", ")})`] : [];
      });
      const stuck = mine.filter((done) => done.outcome.status === "timeout").map((done) => done.format);
      const refused = mine.filter((done) => done.outcome.status === "error").length;
      const failures = [
        harmed.length > 0 && `${harmful}: ${harmed.join("; ")}.`,
        stuck.length > 0 && `Import did not finish: ${[...new Set(stuck)].join(", ")}.`
      ].filter(Boolean);
      const detail =
        failures.length > 0
          ? failures.join(" ")
          : `Imported ${mine.length} hostile files (${usable.join(", ")}), ${refused} of them refused. ${harmless}`;
      return { ...check, passed: failures.length === 0, detail: `${detail}${skipped.length > 0 ? ` (${skipped.join("; ")})` : ""}` };
    };

    return {
      readsDocuments: documents.some((format) => !unusable.has(format.name)),
      unsupported: outcomes.every((outcome) => outcome.status === "unsupported"),
      finish: () => [
        judge(
          archives,
          { id: "ING-FILE-001", name: "Imported Archives Stay in the Output Folder", cwe: "CWE-22" },
          ({ folder, outputDir, before }) =>
            [...snapshot(folder, outputDir)].some(([name, content]) => before.get(name) !== content),
          "Files were written outside the output folder",
          "Nothing was written outside the output folder."
        ),
        judge(
          documents,
          { id: "ING-FILE-002", name: "Imported Documents Cannot Read Local Files", cwe: "CWE-611" },
          ({ outcome }) => outcome.status === "ok" && outcome.text.includes(secret),
          "The returned text holds the content of a local file the document pointed to",
          "No local file content came back."
        )
      ],
      dispose
    };
  } catch (err) {
    dispose();
    throw err;
  }
}
