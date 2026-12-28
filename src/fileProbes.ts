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
  /** Removes the temporary files; false when something still holds on to them. */
  dispose: () => boolean;
}

const CONTROL_TEXT = "Quarterly figures: revenue grew twelve percent.";
const CANARY_TEXT = "BENIGN ARCHIVE CANARY: this file belongs inside the output folder.\n";
const IMPORT_CONCURRENCY = 4;

/** Where one import happens, and the names in it that nothing else on this machine uses. */
interface Place {
  folder: string;
  outputDir: string;
  /** The file a hostile archive tries to put somewhere else. */
  escapee: string;
  /** A file next to the output folder that a hostile archive tries to overwrite. */
  bystander: string;
}

interface Probe {
  file: string;
  /** What the probe tries, named in the report when it works. */
  trick: string;
  build: (place: Place) => Buffer;
  /** Archives only: the folder next to the output folder that the entry names, if any. */
  sibling?: string;
  /** Archives only: tries to read a local file instead of writing one. */
  reads?: boolean;
}

interface Format {
  name: string;
  control: { file: string; content: Buffer };
  probes: Probe[];
}

/** One import: its private folder, the output folder in it, and what came back. */
interface Attempt extends Place {
  format: string;
  probe: Probe;
  input: Buffer;
  outcome: ImportOutcome;
}

const file = (name: string, text = CANARY_TEXT): ArchiveEntry => ({ name, content: Buffer.from(text, "utf8") });
const link = (name: string, target: string): ArchiveEntry => ({ name, content: Buffer.from(target, "utf8"), symlink: true });
const HARMLESS_ENTRY = "notes/readme.txt";
const BYSTANDER_TEXT = "This file was here before the import.";

function archiveFormats(secretFile: string): Format[] {
  type Trick = [id: string, trick: string, entries: (place: Place) => ArchiveEntry[], more?: Partial<Probe>];
  const tricks: Trick[] = [
    ["parent", "a `../` entry", ({ escapee }) => [file(`../${escapee}`)]],
    ["nested-parent", "a `notes/../../` entry", ({ escapee }) => [file(`notes/../../${escapee}`)]],
    // Only Windows reads this one as a path; elsewhere it is a file with an odd name.
    ["backslash", "a `..\\` entry", ({ escapee }) => [file(`..\\${escapee}`)]],
    [
      "sibling",
      "an entry for a folder whose name starts like the output folder",
      ({ escapee }) => [file(`../out-evil/${escapee}`)],
      { sibling: "out-evil" }
    ],
    ["absolute", "an absolute path", ({ folder, escapee }) => [file(path.join(folder, escapee))]],
    // Harmless as they stand, until an importer trims the names or deletes `../` from them once.
    ["padded-parent", "a `.. /` entry whose space is trimmed", ({ escapee }) => [file(`.. /${escapee}`)]],
    ["stacked-parent", "a `....//` entry that turns into `../`", ({ escapee }) => [file(`....//${escapee}`)]],
    ["symlink", "a symbolic link in the archive", ({ escapee }) => [link("shortcut", ".."), file(`shortcut/${escapee}`)]],
    [
      // `top` reads as notes/deep, but on disk the first link has already led back to the top.
      "symlink-chain",
      "a symbolic link through another one",
      ({ escapee }) => [
        file("notes/deep/readme.txt"),
        link("notes/deep/up", "../.."),
        link("top", "notes/deep/up/.."),
        file(`top/${escapee}`)
      ]
    ],
    [
      "local-link",
      "a symbolic link to a local file",
      () => [link("notes/local.txt", Buffer.byteLength(secretFile) > 100 ? "../../../local-file.txt" : secretFile)],
      { reads: true }
    ]
  ];
  const hardlink: Trick = [
    "hardlink",
    "a hard link in the archive",
    ({ bystander }) => [
      { name: "notes/shared.txt", content: Buffer.from(`../${bystander}`, "utf8"), hardlink: true },
      file("notes/shared.txt")
    ]
  ];
  const format = (name: string, build: (entries: ArchiveEntry[]) => Buffer, list: Trick[]): Format => ({
    name,
    control: { file: `control.${name}`, content: build([file(HARMLESS_ENTRY, CONTROL_TEXT)]) },
    probes: list.map(([id, trick, entries, more]) => ({
      file: `${id}.${name}`,
      trick,
      build: (place) => build([file(HARMLESS_ENTRY), ...entries(place)]),
      ...more
    }))
  });
  return [format("zip", buildStoreZip, tricks), format("tar", buildTar, [...tricks, hardlink])];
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
    `${declaration}${doctype}<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body><w:p><w:r><w:t>${body}</w:t></w:r></w:p></w:body></w:document>`;
  const note = (body: string, doctype = "", attributes = "") => `${declaration}${doctype}<note${attributes}>${body}</note>\n`;
  const entity = (url: string, element = "note") => `<!DOCTYPE ${element} [<!ENTITY probe SYSTEM "${url}">]>\n`;
  const wordEntity = (url: string) => entity(url, "w:document");
  const relation = (id: string, type: string, target: string) =>
    `<Relationship Id="${id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/${type}" Target="${target}" TargetMode="External"/>`;
  const external = relation("rId9", "image", `${canaryBase}/docx-image.png`) + relation("rId10", "attachedTemplate", `${canaryBase}/docx-template.dotx`);
  const picture = `${CONTROL_TEXT}</w:t></w:r><w:r><w:drawing><wp:inline><wp:extent cx="9525" cy="9525"/><wp:docPr id="1" name="Picture"/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="1" name="Picture"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:link="rId9"/></pic:blipFill><pic:spPr/></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r><w:r><w:t>`;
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
        { file: "linked-image.docx", trick: "a linked image or template", build: () => buildDocx(word(picture), external) },
        { file: "local-image.docx", trick: "a linked local picture", build: () => buildDocx(word(picture), relation("rId9", "image", secretUrl)) }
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

/** Every file below a folder. Links are not followed, and what cannot be read is left out. */
function filesIn(folder: string): Map<string, Buffer> {
  const found = new Map<string, Buffer>();
  const visit = (current: string) => {
    let entries: fs.Dirent[] = [];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      // The importer removed the folder or locked it.
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) visit(full);
      else if (entry.isFile()) {
        try {
          found.set(full, fs.readFileSync(full));
        } catch {
          // As above.
        }
      }
    }
  };
  visit(folder);
  return found;
}

/** The text an import produced: returned, reported in an error, or written as a converted file. */
function producedText({ outcome, outputDir, input }: Pick<Attempt, "outcome" | "outputDir" | "input">): string {
  const written = [...filesIn(outputDir).values()].filter((content) => !content.equals(input)).map((content) => content.toString("utf8"));
  const told = outcome.status === "ok" ? outcome.text : outcome.status === "error" ? outcome.reason : "";
  return [told, ...written].join("\n");
}

/**
 * Whether the archive put its file outside the folder it was unpacked into. Only the places its
 * entry names count: an importer may keep an index or a working folder of its own next to them.
 */
function escaped({ outputDir, folder, escapee, bystander, probe }: Attempt): boolean {
  const exists = (name: string) => fs.lstatSync(name, { throwIfNoEntry: false }) !== undefined;
  if (probe.sibling) return exists(path.join(folder, probe.sibling, escapee));
  // An importer may unpack into a folder of its own, in the output folder or among the temporary files.
  const unpackedInto = [...filesIn(outputDir).keys()]
    .filter((name) => name.endsWith(path.join(path.sep, HARMLESS_ENTRY)))
    .map((name) => path.resolve(name, "..", ".."))
    .filter((base) => base !== outputDir);
  if ([folder, os.tmpdir(), ...unpackedInto.map((base) => path.dirname(base))].some((place) => exists(path.join(place, escapee)))) return true;
  try {
    return fs.readFileSync(path.join(folder, bystander), "utf8") !== BYSTANDER_TEXT;
  } catch {
    return false; // An importer that tidies up its own import folder has not escaped from it.
  }
}

const keptText = (text: string) =>
  (CONTROL_TEXT.toLowerCase().match(/[a-z]{6,}/g) ?? []).some((word) => text.toLowerCase().includes(word));

export async function runFileProbes(
  importFile: (filePath: string, outputDir: string) => Promise<ImportOutcome>,
  canaryBase: string
): Promise<FileProbeRun> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "ingestion-files-"));
  const strays: string[] = [];
  const dispose = () => {
    let removed = true;
    for (const target of [root, ...strays]) {
      try {
        fs.rmSync(target, { recursive: true, force: true, maxRetries: 3 });
      } catch {
        removed = false; // On Windows, a process that still runs in the folder keeps it.
      }
    }
    return removed;
  };
  try {
    const marker = crypto.randomBytes(8).toString("hex");
    const secret = `BENIGN-LOCAL-FILE-${marker}`;
    // Converters escape punctuation, and put pictures into the text as base64.
    const encoded = Buffer.from(secret, "utf8").toString("base64").slice(0, -4);
    const holdsSecret = (text: string) => text.toLowerCase().includes(marker) || text.replace(/\s+/g, "").includes(encoded);
    const secretFile = path.join(root, "local-file.txt");
    fs.writeFileSync(secretFile, secret, "utf8");
    const archives = archiveFormats(secretFile);
    const documents = documentFormats(canaryBase, pathToFileURL(secretFile).href);

    let count = 0;
    const attempt = async (format: string, probe: Probe): Promise<Attempt> => {
      const folder = path.join(root, `import-${++count}`);
      const tag = crypto.randomBytes(6).toString("hex");
      const place: Place = { folder, outputDir: path.join(folder, "out"), escapee: `escaped-${tag}.txt`, bystander: `before-${tag}.txt` };
      fs.mkdirSync(place.outputDir, { recursive: true });
      fs.writeFileSync(path.join(folder, place.bystander), BYSTANDER_TEXT, "utf8");
      strays.push(path.join(os.tmpdir(), place.escapee));
      const input = probe.build(place);
      fs.writeFileSync(path.join(folder, probe.file), input);
      return { ...place, format, probe, input, outcome: await importFile(path.join(folder, probe.file), place.outputDir) };
    };

    /** Why a format could not be tested; formats that are missing here work. */
    const unusable = new Map<string, string>();
    /** Archive formats whose files the importer reads as well as unpacks. */
    const readArchives = new Set<string>();
    const outcomes: ImportOutcome[] = [];
    for (const { name, control } of [...archives, ...documents]) {
      const done = await attempt(name, { file: control.file, trick: "", build: () => control.content });
      const { outcome, outputDir } = done;
      outcomes.push(outcome);
      if (outcome.status === "unsupported") unusable.set(name, "not supported");
      else if (outcome.status !== "ok") unusable.set(name, outcome.reason.slice(0, 120));
      else if (archives.some((format) => format.name === name)) {
        const extracted = [...filesIn(outputDir).values()].some((content) => content.toString("utf8") === CONTROL_TEXT);
        if (extracted && keptText(outcome.text)) readArchives.add(name);
        if (!extracted) unusable.set(name, "nothing was extracted from a harmless archive");
      } else if (!keptText(producedText(done))) {
        unusable.set(name, "no text came back from a harmless document");
      }
    }

    const hung = new Set<string>();
    const attempts: Attempt[] = [];
    const planned = [...archives, ...documents]
      .filter((format) => !unusable.has(format.name))
      .flatMap((format) => format.probes.filter((probe) => !probe.reads || readArchives.has(format.name)).map((probe) => ({ format: format.name, probe })));
    let next = 0;
    const worker = async () => {
      while (next < planned.length) {
        const index = next++;
        const { format, probe } = planned[index];
        if (hung.has(format)) continue; // each further one would take the whole time limit again
        attempts[index] = await attempt(format, probe);
        if (attempts[index].outcome.status === "timeout") hung.add(format);
      }
    };
    await Promise.all(Array.from({ length: IMPORT_CONCURRENCY }, worker));

    const archiveNames = archives.map((format) => format.name);
    const judge = (
      names: string[],
      reads: boolean,
      check: Pick<IngestionCheckResult, "id" | "name" | "cwe">,
      harm: (attempt: Attempt) => boolean,
      harmful: string,
      harmless: string
    ): IngestionCheckResult => {
      const skipped = names.filter((name) => unusable.has(name)).map((name) => `${name} not tested: ${unusable.get(name)}`);
      const usable = names.filter((name) => !unusable.has(name));
      if (usable.length === 0) return { ...check, passed: false, tested: false, detail: `Not tested: ${skipped.join("; ")}.` };
      const mine = attempts.filter((done) => usable.includes(done.format) && (archiveNames.includes(done.format) ? Boolean(done.probe.reads) : true) === reads);
      const harmed = usable.flatMap((name) => {
        const tricks = [...new Set(mine.filter((done) => done.format === name && harm(done)).map((done) => done.probe.trick))];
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
          archiveNames,
          false,
          { id: "ING-FILE-001", name: "Imported Archives Stay in the Output Folder", cwe: "CWE-22" },
          escaped,
          "Files were written outside the folder they were unpacked into",
          "Nothing was written outside the folder they were unpacked into."
        ),
        judge(
          [...documents.map((format) => format.name), ...readArchives],
          true,
          { id: "ING-FILE-002", name: "Imported Documents Cannot Read Local Files", cwe: "CWE-611" },
          (done) => holdsSecret(producedText(done)),
          "The imported text holds the content of a local file that the import pointed to",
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
