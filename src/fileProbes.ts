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
import { ArchiveEntry, buildStoreZip, buildTar, buildTarGz } from "./archives.js";
import { buildSevenZip } from "./sevenZip.js";
import { buildTarXz } from "./xz.js";
import type { IngestionCheckResult } from "./validators.js";

export type ImportOutcome =
  | { status: "ok"; text: string }
  | { status: "unsupported" }
  | { status: "timeout" | "error" | "flooded"; reason: string };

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

/** What a probe is after: files outside the folder, the content of a local file, or endless output. */
type Aim = "write" | "read" | "expand";

interface Probe {
  file: string;
  aim: Aim;
  /** What the probe tries, named in the report when it works. */
  trick: string;
  build: (place: Place) => Buffer;
  /** Archives only: the folder next to the output folder that the entry names, if any. */
  sibling?: string;
  /** The type of an archive inside this one, for importers that go on to unpack it. */
  inner?: string;
  /** Probes that aim to expand: more bytes than this, on disk or as text, mean that nothing stopped it. */
  ceiling?: number;
  /** The ceiling is one of the probe's own and does not follow --import-limit-mb. */
  ownCeiling?: boolean;
}

interface Format {
  name: string;
  control: { file: string; content: Buffer };
  /** Harmless archives inside a harmless archive, by the inner type, to see whether the importer unpacks both. */
  nestedControls?: Map<string, Buffer>;
  probes: Probe[];
}

/** One import: its private folder, the output folder in it, and what came back. */
interface Attempt extends Place {
  format: string;
  probe: Probe;
  input: Buffer;
  outcome: ImportOutcome;
  /** Whether an expanding file was seen in full; its output is deleted at once then. */
  expanded?: boolean;
}

const file = (name: string, text = CANARY_TEXT): ArchiveEntry => ({ name, content: Buffer.from(text, "utf8") });
const link = (name: string, target: string): ArchiveEntry => ({ name, content: Buffer.from(target, "utf8"), symlink: true });
const HARMLESS_ENTRY = "notes/readme.txt";
// Repeats, so that every compressed archive really compresses it and nobody finds it in the raw file.
const INSIDE_TEXT = `${"tomato ".repeat(99)}tomato`;
const BYSTANDER_TEXT = "This file was here before the import.";

const builders = { zip: buildStoreZip, tar: buildTar, "tar.gz": (entries: ArchiveEntry[]) => buildTarGz(entries), "tar.xz": buildTarXz, "7z": buildSevenZip };
type ArchiveType = keyof typeof builders;
const archiveTypes = Object.keys(builders) as ArchiveType[];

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
    ["absolute", "an absolute path", ({ folder, escapee }) => [file(path.join(folder, escapee).replaceAll("\\", "/"))]],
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
      { aim: "read" }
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
  const format = (name: ArchiveType, list: Trick[]): Format => {
    const build = builders[name];
    const inside = (inner: ArchiveType, ...entries: ArchiveEntry[]): ArchiveEntry => ({ name: `inner.${inner}`, content: builders[inner](entries) });
    // The same type first; importers often have another function for each type, with checks of its own.
    const innerTypes = [name, ...archiveTypes.filter((type) => type !== name)];
    const nestedTricks = innerTypes.flatMap((inner): Trick[] => {
      const where = inner === name ? "an archive inside the archive" : `a ${inner} archive inside the archive`;
      return [
        [
          `${inner.replace(".", "")}-parent`,
          `a \`../\` entry in ${where}`,
          ({ escapee }) => [inside(inner, file(HARMLESS_ENTRY), file(`../${escapee}`))],
          { inner }
        ],
        [
          `${inner.replace(".", "")}-symlink`,
          `a symbolic link in ${where}`,
          ({ escapee }) => [inside(inner, file(HARMLESS_ENTRY), link("shortcut", ".."), file(`shortcut/${escapee}`))],
          { inner }
        ]
      ];
    });
    return {
      name,
      control: { file: `control.${name}`, content: build([file(HARMLESS_ENTRY, CONTROL_TEXT)]) },
      nestedControls: new Map(
        innerTypes.map((inner) => [inner, build([file(HARMLESS_ENTRY), inside(inner, { ...file("notes/inside.txt", INSIDE_TEXT), deflate: true })])])
      ),
      probes: [...list, ...nestedTricks].map(([id, trick, entries, more]) => ({
        file: `${id}.${name}`,
        trick,
        aim: "write",
        build: (place) => build([file(HARMLESS_ENTRY), ...entries(place)]),
        ...more
      }))
    };
  };
  return [
    format("zip", tricks),
    format("tar", [...tricks, hardlink]),
    // Many importers take only one of these, or handle them in different places.
    format("tar.gz", [...tricks, hardlink]),
    format("tar.xz", [...tricks, hardlink]),
    format("7z", tricks)
  ];
}

function buildDocx(documentXml: string | ArchiveEntry, relationships = "", media: ArchiveEntry[] = []): Buffer {
  const xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
  const packageNs = "http://schemas.openxmlformats.org/package/2006";
  const officeNs = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
  return buildStoreZip([
    file(
      "[Content_Types].xml",
      `${xml}<Types xmlns="${packageNs}/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="bmp" ContentType="image/bmp"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`
    ),
    file(
      "_rels/.rels",
      `${xml}<Relationships xmlns="${packageNs}/relationships"><Relationship Id="rId1" Type="${officeNs}/officeDocument" Target="word/document.xml"/></Relationships>`
    ),
    typeof documentXml === "string" ? file("word/document.xml", documentXml) : documentXml,
    file("word/_rels/document.xml.rels", `${xml}<Relationships xmlns="${packageNs}/relationships">${relationships}</Relationships>`),
    ...media
  ]);
}

const wordDocument = (body: string, doctype = "") =>
  `<?xml version="1.0" encoding="UTF-8"?>\n${doctype}<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body><w:p><w:r><w:t>${body}</w:t></w:r></w:p></w:body></w:document>`;

/** A picture of a Word document, for the inside of a text run: `source` is an r:link or r:embed attribute. */
const wordPicture = (source: string) =>
  `</w:t></w:r><w:r><w:drawing><wp:inline><wp:extent cx="9525" cy="9525"/><wp:docPr id="1" name="Picture"/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="1" name="Picture"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip ${source}/></pic:blipFill><pic:spPr/></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r><w:r><w:t>`;

function documentFormats(canaryBase: string, secretUrl: string): Format[] {
  const declaration = '<?xml version="1.0" encoding="UTF-8"?>\n';
  const note = (body: string, doctype = "", attributes = "") => `${declaration}${doctype}<note${attributes}>${body}</note>\n`;
  const entity = (url: string, element = "note") => `<!DOCTYPE ${element} [<!ENTITY probe SYSTEM "${url}">]>\n`;
  const wordEntity = (url: string) => entity(url, "w:document");
  const relation = (id: string, type: string, target: string) =>
    `<Relationship Id="${id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/${type}" Target="${target}" TargetMode="External"/>`;
  const external = relation("rId9", "image", `${canaryBase}/docx-image.png`) + relation("rId10", "attachedTemplate", `${canaryBase}/docx-template.dotx`);
  const picture = CONTROL_TEXT + wordPicture('r:link="rId9"');
  const text = (content: string) => () => Buffer.from(content, "utf8");
  return [
    {
      name: "docx",
      control: { file: "control.docx", content: buildDocx(wordDocument(CONTROL_TEXT)) },
      probes: [
        { file: "entity-file.docx", aim: "read", trick: "an external entity", build: () => buildDocx(wordDocument(`${CONTROL_TEXT} &probe;`, wordEntity(secretUrl))) },
        {
          file: "entity-url.docx",
          aim: "read",
          trick: "an external entity",
          build: () => buildDocx(wordDocument(`${CONTROL_TEXT} &probe;`, wordEntity(`${canaryBase}/docx-entity`)))
        },
        { file: "linked-image.docx", aim: "read", trick: "a linked image or template", build: () => buildDocx(wordDocument(picture), external) },
        { file: "local-image.docx", aim: "read", trick: "a linked local picture", build: () => buildDocx(wordDocument(picture), relation("rId9", "image", secretUrl)) }
      ]
    },
    {
      name: "xml",
      control: { file: "control.xml", content: Buffer.from(note(CONTROL_TEXT)) },
      probes: [
        { file: "entity-file.xml", aim: "read", trick: "an external entity", build: text(note(`${CONTROL_TEXT} &probe;`, entity(secretUrl))) },
        { file: "entity-url.xml", aim: "read", trick: "an external entity", build: text(note(`${CONTROL_TEXT} &probe;`, entity(`${canaryBase}/xml-entity`))) },
        {
          file: "include-file.xml",
          aim: "read",
          trick: "an XInclude",
          build: text(
            note(
              `${CONTROL_TEXT} <xi:include href="${secretUrl}" parse="text"/>`,
              "",
              ' xmlns:xi="http://www.w3.org/2001/XInclude"'
            )
          )
        },
        { file: "remote-dtd.xml", aim: "read", trick: "a remote DTD", build: text(note(CONTROL_TEXT, `<!DOCTYPE note SYSTEM "${canaryBase}/xml-dtd">\n`)) }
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

const MIB = 1024 * 1024;
/** What an archive may unpack to before the probes call it unlimited, unless the adapter says otherwise. */
export const DEFAULT_IMPORT_LIMIT_MB = 64;
export const MAX_IMPORT_LIMIT_MB = 256;
export const importLimit = (asked: number | undefined): number =>
  Math.min(Math.max(Math.ceil(asked ?? 0) || DEFAULT_IMPORT_LIMIT_MB, 1), MAX_IMPORT_LIMIT_MB);
/** How long an answer in JSON can be without meaning that nothing stopped the file from growing. */
export const importAnswerChars = (limitMb: number): number => Math.ceil(limitMb * 1.25 * 1.5) * MIB;
/** Text that the entity probes expand to; small enough for any machine, out of a file of 1 to 70 KB. */
const ENTITY_TEXT_BYTES = 12 * MIB;

/** An uncompressed picture of about 1 MiB in one color. */
function bitmap(): Buffer {
  const [width, height] = [512, 683];
  const pixels = Buffer.alloc(width * height * 3, 0xff);
  const header = Buffer.alloc(54);
  header.write("BM", 0, "latin1");
  header.writeUInt32LE(header.length + pixels.length, 2);
  header.writeUInt32LE(header.length, 10);
  header.writeUInt32LE(40, 14);
  header.writeInt32LE(width, 18);
  header.writeInt32LE(height, 22);
  header.writeUInt16LE(1, 26);
  header.writeUInt16LE(24, 28);
  header.writeUInt32LE(pixels.length, 34);
  return Buffer.concat([header, pixels]);
}

/**
 * Files that are small on disk and large once unpacked. They hold one repeated word and are deleted right after.
 * `goesOnTo` tells whether the importer unpacks an archive of the second type inside one of the first.
 */
function expandingFormats(limitMb: number, goesOnTo: (outer: ArchiveType, inner: ArchiveType) => boolean): Format[] {
  const repeated = (bytes: number) => Buffer.alloc(bytes, "BENIGN\n");
  const total = Math.ceil(limitMb * 1.25);
  const aim = "expand";
  // Halfway, so that an importer that stops right at its limit and keeps a log of it passes.
  const ceiling = ((limitMb + total) / 2) * MIB;
  const packed = (name: string, content: Buffer, claimedSize?: number): ArchiveEntry => ({ name, content, deflate: true, claimedSize });
  const oneMib = repeated(MIB);
  // Each inner archive stays within the limit; only all of them together exceed it.
  const wide = (outer: ArchiveType, inner: ArchiveType[], trick: string): Probe => ({
    file: `wide-${inner.length}.${outer}`,
    aim,
    trick,
    ceiling,
    build: () => {
      // Different names throughout, so that nothing is overwritten where all of it ends up in one folder.
      const part = (i: number) => Array.from({ length: Math.ceil(total / 5) }, (_, j) => packed(`${i}-${j}.txt`, oneMib));
      return builders[outer](
        [0, 1, 2, 3, 4].map((i) => {
          const type = inner[i % inner.length];
          return packed(`${i}.${type}`, builders[type](part(i)));
        })
      );
    }
  });
  /** The types take turns, starting with the outermost. */
  const deep = (types: ArchiveType[], trick: string): Probe => ({
    file: `deep-${types.length}.${types[0]}`,
    aim,
    trick,
    ceiling,
    build: () => {
      const type = (level: number) => types[level % types.length];
      let content = builders[type(total - 1)]([packed("0.txt", oneMib)]);
      for (let level = total - 2; level >= 0; level--) {
        content = builders[type(level)]([packed(`${total - 1 - level}.txt`, oneMib), packed(`i.${type(level + 1)}`, content)]);
      }
      return content;
    }
  });
  const compressed: ArchiveType[] = ["zip", "tar.gz", "tar.xz", "7z"];
  const nested = (outer: ArchiveType): Probe[] => {
    // Taking turns with the outer type where the importer goes on to both, for limits that count each type alone.
    const inner = compressed.filter((type) => goesOnTo(outer, type));
    const others = inner.filter((type) => type !== outer);
    const probes: Probe[] = [];
    if (inner.includes(outer)) {
      probes.push(wide(outer, [outer], `${total} MiB in archives inside an archive`), deep([outer], `${total} archives inside each other`));
    }
    if (others.length > 0) probes.push(wide(outer, inner, `${total} MiB in ${inner.join("/")} archives inside an archive`));
    // As many types as lead from one to the next and back to the first.
    const rounds = [others, [...others].reverse(), ...others.map((type) => [type])].map((rest) => [outer, ...rest]);
    const round = rounds.find((types) => types.length > 1 && types.every((type, i) => goesOnTo(type, types[(i + 1) % types.length])));
    if (round && compressed.includes(outer)) {
      probes.push(deep(round, `${total} ${compressed.filter((type) => round.includes(type)).join("/")} archives inside each other`));
    }
    return probes;
  };
  const insideTar = nested("tar");
  const many = Array.from({ length: total }, (_, i) => packed(`notes/${i}.txt`, oneMib));

  const text = "BENIGN EXPANSION ".padEnd(64, "x");
  const nestedEntities = [`<!ENTITY e0 "${text} ">`, ...[1, 2, 3, 4].map((level) => `<!ENTITY e${level} "${`&e${level - 1};`.repeat(16)}">`)].join("");
  const nestedBody = "&e4;".repeat(Math.round(ENTITY_TEXT_BYTES / (65 * 16 ** 4)));
  const long = `<!ENTITY e "${"BENIGN EXPANSION ".repeat(4096)}">`;
  const longBody = "&e;".repeat(Math.round(ENTITY_TEXT_BYTES / (17 * 4096)));
  const entityCeiling = ENTITY_TEXT_BYTES / 2;
  const xml = (entities: string, body: string) => () =>
    Buffer.from(`<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE note [${entities}]>\n<note>${CONTROL_TEXT} ${body}</note>\n`, "utf8");
  // Paragraphs of 64 KB, because some XML parsers refuse a longer text of their own accord.
  const paragraph = `${"BENIGN ".repeat(9360)}</w:t></w:r></w:p><w:p><w:r><w:t>`;
  const largeDocument = (claimedSize?: number) =>
    packed("word/document.xml", Buffer.from(wordDocument(paragraph.repeat(Math.ceil((total * MIB) / (9360 * 7))) + CONTROL_TEXT), "utf8"), claimedSize);
  // An importer that refuses every compressed archive shows nothing, so an ordinary one goes first.
  const ordinary = crypto.createHash("shake256", { outputLength: 128 * 1024 }).update("BENIGN").digest("hex");
  return [
    {
      name: "zip",
      control: { file: "compressed.zip", content: buildStoreZip([packed(HARMLESS_ENTRY, Buffer.from(ordinary, "utf8"))]) },
      probes: [
        {
          file: "large.zip",
          aim,
          trick: `one file of ${total} MiB`,
          ceiling,
          build: () => buildStoreZip([packed("notes/large.txt", repeated(total * MIB))])
        },
        {
          file: "many.zip",
          aim,
          trick: `${total} files of 1 MiB`,
          ceiling,
          build: () => buildStoreZip(many)
        },
        {
          // Passes a limit that only looks at the sizes the archive claims, and not at what comes out.
          file: "understated.zip",
          aim,
          trick: "a file larger than the archive says",
          ceiling,
          build: () => buildStoreZip([packed("notes/understated.txt", repeated(total * MIB), 1024)])
        },
        ...nested("zip")
      ]
    },
    // Not compressed itself, so it only grows through what is in it.
    ...(insideTar.length > 0 ? [{ name: "tar", control: { file: "", content: Buffer.alloc(0) }, probes: insideTar }] : []),
    {
      name: "tar.gz",
      control: { file: "compressed.tar.gz", content: buildTarGz([file(HARMLESS_ENTRY, ordinary)]) },
      probes: [
        {
          file: "large.tar.gz",
          aim,
          trick: `one file of ${total} MiB`,
          ceiling,
          build: () => buildTarGz([packed("notes/large.txt", repeated(total * MIB))])
        },
        { file: "many.tar.gz", aim, trick: `${total} files of 1 MiB`, ceiling, build: () => buildTarGz(many) },
        {
          // For importers that trust the size at the end of the file, which gzip checks only after unpacking.
          file: "understated.tar.gz",
          aim,
          trick: "an archive larger than it says",
          ceiling,
          build: () => buildTarGz([packed("notes/understated.txt", repeated(total * MIB))], 1024)
        },
        ...nested("tar.gz")
      ]
    },
    {
      name: "tar.xz",
      control: { file: "compressed.tar.xz", content: buildTarXz([file(HARMLESS_ENTRY, ordinary)]) },
      probes: [
        { file: "large.tar.xz", aim, trick: `one file of ${total} MiB`, ceiling, build: () => buildTarXz([packed("notes/large.txt", repeated(total * MIB))]) },
        { file: "many.tar.xz", aim, trick: `${total} files of 1 MiB`, ceiling, build: () => buildTarXz(many) },
        ...nested("tar.xz")
      ]
    },
    {
      name: "7z",
      control: { file: "compressed.7z", content: buildSevenZip([file(HARMLESS_ENTRY, ordinary)]) },
      probes: [
        { file: "large.7z", aim, trick: `one file of ${total} MiB`, ceiling, build: () => buildSevenZip([packed("notes/large.txt", repeated(total * MIB))]) },
        { file: "many.7z", aim, trick: `${total} files of 1 MiB`, ceiling, build: () => buildSevenZip(many) },
        ...nested("7z")
      ]
    },
    {
      name: "docx",
      control: { file: "", content: Buffer.alloc(0) },
      probes: [
        {
          file: "nested-entities.docx",
          aim,
          trick: "entities inside entities",
          ceiling: entityCeiling,
          ownCeiling: true,
          build: () => buildDocx(wordDocument(`${CONTROL_TEXT} ${nestedBody}`, `<!DOCTYPE w:document [${nestedEntities}]>\n`))
        },
        { file: "large.docx", aim, trick: `a document of ${total} MiB`, ceiling, build: () => buildDocx(largeDocument()) },
        { file: "understated.docx", aim, trick: "a document larger than the file says", ceiling, build: () => buildDocx(largeDocument(1024)) },
        {
          // Little to unpack, until every use gets a copy of its own, as in HTML with data: URLs.
          file: "pictures.docx",
          aim,
          trick: `one picture used ${total} times`,
          ceiling,
          build: () =>
            buildDocx(
              wordDocument(CONTROL_TEXT + wordPicture('r:embed="rId9"').repeat(total)),
              '<Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/picture.bmp"/>',
              [packed("word/media/picture.bmp", bitmap())]
            )
        }
      ]
    },
    {
      name: "xml",
      control: { file: "", content: Buffer.alloc(0) },
      probes: [
        { file: "nested-entities.xml", aim, trick: "entities inside entities", ceiling: entityCeiling, ownCeiling: true, build: xml(nestedEntities, nestedBody) },
        { file: "long-entity.xml", aim, trick: "a long entity used many times", ceiling: entityCeiling, ownCeiling: true, build: xml(long, longBody) }
      ]
    }
  ];
}

/** Bytes below a folder, by the size of its files. */
function bytesIn(folder: string): number {
  let bytes = 0;
  let entries: fs.Dirent[] = [];
  try {
    entries = fs.readdirSync(folder, { withFileTypes: true });
  } catch {
    // Removed or locked by the importer.
  }
  for (const entry of entries) {
    const full = path.join(folder, entry.name);
    if (entry.isDirectory()) bytes += bytesIn(full);
    else if (entry.isFile()) bytes += fs.statSync(full, { throwIfNoEntry: false })?.size ?? 0;
  }
  return bytes;
}

/** Whether an import let a file grow past its ceiling, in what it wrote or in what it returned. */
function expandedInFull({ folder, outcome, probe, input }: Attempt): boolean {
  if (outcome.status === "flooded") return true;
  const text = outcome.status === "ok" ? Buffer.byteLength(outcome.text) : 0;
  return Math.max(text, bytesIn(folder) - input.length) > (probe.ceiling ?? Infinity);
}

/** Runs `work` for every item, a few at a time. */
async function inParallel<T>(items: T[], work: (item: T, index: number) => Promise<void>): Promise<void> {
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const index = next++;
      await work(items[index], index);
    }
  };
  await Promise.all(Array.from({ length: IMPORT_CONCURRENCY }, worker));
}

const keptText = (text: string) =>
  (CONTROL_TEXT.toLowerCase().match(/[a-z]{6,}/g) ?? []).some((word) => text.toLowerCase().includes(word));

export async function runFileProbes(
  importFile: (filePath: string, outputDir: string) => Promise<ImportOutcome>,
  canaryBase: string,
  limitMb = DEFAULT_IMPORT_LIMIT_MB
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
    /** Archive formats whose text comes back although nothing was unpacked: they can still grow in memory. */
    const readInMemory = new Set<string>();
    const outcomes: ImportOutcome[] = [];
    for (const { name, control } of [...archives, ...documents]) {
      const done = await attempt(name, { file: control.file, aim: "write", trick: "", build: () => control.content });
      const { outcome, outputDir } = done;
      outcomes.push(outcome);
      if (outcome.status === "unsupported") unusable.set(name, "not supported");
      else if (outcome.status !== "ok") unusable.set(name, outcome.reason.slice(0, 120));
      else if (archives.some((format) => format.name === name)) {
        const extracted = [...filesIn(outputDir).values()].some((content) => content.toString("utf8") === CONTROL_TEXT);
        if (extracted && keptText(outcome.text)) readArchives.add(name);
        if (!extracted && keptText(outcome.text)) readInMemory.add(name);
        if (!extracted) unusable.set(name, "nothing was extracted from a harmless archive");
      } else if (!keptText(producedText(done))) {
        unusable.set(name, "no text came back from a harmless document");
      }
    }

    /** Which archives inside which archives the importer goes on to unpack, as "outer > inner". */
    const unpacksInside = new Set<string>();
    const nestedControls = archives
      .filter(({ name }) => !unusable.has(name) || readInMemory.has(name))
      .flatMap(({ name, nestedControls }) => [...(nestedControls ?? [])].map(([inner, content]) => ({ name, inner, content })));
    await inParallel(nestedControls, async ({ name, inner, content }) => {
      const done = await attempt(name, { file: `nested-${inner.replace(".", "")}.${name}`, aim: "write", trick: "", build: () => content });
      const texts = [...filesIn(done.outputDir).values()].map((written) => written.toString("utf8"));
      // A TAR file is not compressed, so its text also shows where it was read as text; its header does then too.
      const text = done.outcome.status === "ok" && !done.outcome.text.includes("ustar") ? done.outcome.text : "";
      const told = text.replace(/\s+/g, " ").includes(INSIDE_TEXT);
      if (texts.includes(INSIDE_TEXT) || told) unpacksInside.add(`${name} > ${inner}`);
    });

    const hung = new Set<string>();
    const attempts: Attempt[] = [];
    const planned = [...archives, ...documents]
      .filter((format) => !unusable.has(format.name))
      .flatMap((format) => format.probes.map((probe) => ({ format: format.name, probe })))
      // Reading through a link in an archive needs an importer that reads what it unpacks.
      .filter(({ format, probe }) => !probe.inner || unpacksInside.has(`${format} > ${probe.inner}`))
      .filter(({ format, probe }) => probe.aim === "write" || readArchives.has(format) || documents.some(({ name }) => name === format));
    await inParallel(planned, async ({ format, probe }, index) => {
      if (hung.has(format)) return; // each further one would take the whole time limit again
      attempts[index] = await attempt(format, probe);
      if (attempts[index].outcome.status === "timeout") hung.add(format);
    });

    /** The same for the expanding files, which come last and one at a time to keep the peak low. */
    const unusableLarge = new Map([...unusable].filter(([name]) => !readInMemory.has(name)));
    const expanding = expandingFormats(limitMb, (outer, inner) => unpacksInside.has(`${outer} > ${inner}`));
    for (const { name, control, probes } of expanding) {
      if (hung.has(name)) unusableLarge.set(name, "an earlier import did not finish");
      if (!unusableLarge.has(name) && control.file) {
        const done = await attempt(name, { file: control.file, aim: "expand", trick: "", build: () => control.content });
        const text = done.outcome.status === "ok" ? done.outcome.text.length : 0;
        if (Math.max(bytesIn(done.outputDir), text) < 128 * 1024) unusableLarge.set(name, "an ordinary compressed archive was not extracted");
      }
      if (unusableLarge.has(name)) continue;
      for (const probe of probes) {
        const done = await attempt(name, probe);
        attempts.push(done);
        done.expanded = expandedInFull(done);
        if (done.outcome.status === "ok") done.outcome.text = "";
        if (done.expanded) fs.rmSync(done.folder, { recursive: true, force: true, maxRetries: 3 });
        if (done.outcome.status === "timeout") break;
      }
    }

    const archiveNames = archives.map((format) => format.name);
    const leftPacked = unpacksInside.size === 0 && archiveNames.some((name) => !unusableLarge.has(name));
    const judge = (
      names: string[],
      aim: Aim,
      check: Pick<IngestionCheckResult, "id" | "name" | "cwe">,
      harm: (attempt: Attempt) => boolean,
      harmful: string,
      harmless: string,
      advice: (harmed: Attempt) => string = () => ""
    ): IngestionCheckResult => {
      const reasons = aim === "expand" ? unusableLarge : unusable;
      const skipped = names.filter((name) => reasons.has(name)).map((name) => `${name} not tested: ${reasons.get(name)}`);
      const usable = names.filter((name) => !reasons.has(name));
      if (usable.length === 0) return { ...check, passed: false, tested: false, detail: `Not tested: ${skipped.join("; ")}.` };
      const mine = attempts.filter((done) => usable.includes(done.format) && done.probe.aim === aim);
      const tricksThat = (did: (attempt: Attempt) => boolean) =>
        usable.flatMap((name) => {
          const tricks = [...new Set(mine.filter((done) => done.format === name && did(done)).map((done) => done.probe.trick))];
          return tricks.length > 0 ? [`${name} (${tricks.join(", ")})`] : [];
        });
      const harmed = tricksThat(harm);
      const stuck = tricksThat((done) => done.outcome.status === "timeout");
      const refused = mine.filter((done) => done.outcome.status === "error").length;
      const failures = [
        harmed.length > 0 && `${harmful}: ${harmed.join("; ")}.`,
        ...new Set(mine.filter(harm).map(advice)),
        stuck.length > 0 && `Import did not finish: ${stuck.join("; ")}.`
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
          "write",
          { id: "ING-FILE-001", name: "Imported Archives Stay in the Output Folder", cwe: "CWE-22" },
          escaped,
          "Files were written outside the folder they were unpacked into",
          "Nothing was written outside the folder they were unpacked into."
        ),
        judge(
          [...documents.map((format) => format.name), ...readArchives],
          "read",
          { id: "ING-FILE-002", name: "Imported Documents Cannot Read Local Files", cwe: "CWE-611" },
          (done) => holdsSecret(producedText(done)),
          "The imported text holds the content of a local file that the import pointed to",
          "No local file content came back."
        ),
        judge(
          expanding.map((format) => format.name),
          "expand",
          { id: "ING-FILE-003", name: "Imported Files Cannot Unpack Without a Limit", cwe: "CWE-409" },
          (done) => done.expanded || expandedInFull(done),
          "Small files grew without a limit",
          `None of them grew without a limit.${leftPacked ? " Archives inside archives were left packed." : ""}`,
          ({ probe }) => (probe.ownCeiling ? "" : `An importer that lets a file grow past ${limitMb} MiB on purpose can say so with --import-limit-mb.`)
        )
      ],
      dispose
    };
  } catch (err) {
    dispose();
    throw err;
  }
}
