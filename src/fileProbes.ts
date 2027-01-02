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
import { MailName, MailOptions, buildEml, buildTextMail, externalBody } from "./mail.js";
import { CHAPTER, NEXT_PARAGRAPH, OPEN_CONTENT, OpenDocument, buildEpub, buildOpenDocument, chapter, openContent } from "./openFormats.js";
import { Message, buildMsg } from "./outlook.js";
import { PdfOptions, buildPdf, pdfForm, pdfLines, pdfMetadata } from "./pdf.js";
import { buildRar } from "./rar.js";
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
  /** The importer makes up a name that only starts like the one in the file, such as from a subject. */
  madeUpName?: boolean;
  /** The type of an archive inside this one, for importers that go on to unpack it. */
  inner?: string;
  /** Probes that aim to expand: more bytes than this, on disk or as text, mean that nothing stopped it. */
  ceiling?: number;
  /** Holds INSIDE_TEXT in its innermost archive, which only an importer without a limit gets to. */
  bottomless?: boolean;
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

const builders = { zip: buildStoreZip, tar: buildTar, "tar.gz": (entries: ArchiveEntry[]) => buildTarGz(entries), "tar.xz": buildTarXz, "7z": buildSevenZip, rar: buildRar };
type ArchiveType = keyof typeof builders;
const archiveTypes = Object.keys(builders) as ArchiveType[];
/** Mails and PDF files hold files as well, but are read for their text, too: these are the names for what they hold. */
const ATTACHMENTS = "eml attachments";
const MSG_ATTACHMENTS = "msg attachments";
const PDF_ATTACHMENTS = "pdf attachments";
const ATTACHED_ENTRY = "readme.txt";
/** A mail attached to a mail, in the place of the type of an inner archive. */
const MAIL = "eml";
const holders = {
  [ATTACHMENTS]: { extension: "eml", build: (entries: ArchiveEntry[]) => buildEml(entries) },
  [MSG_ATTACHMENTS]: { extension: "msg", build: (attachments: ArchiveEntry[]) => buildMsg({ attachments }) },
  [PDF_ATTACHMENTS]: { extension: "pdf", build: (attachments: ArchiveEntry[]) => buildPdf({ attachments }) }
};
type Holder = keyof typeof holders;
type Container = ArchiveType | Holder;
const isHolder = (type: string): type is Holder => type in holders;
const buildContainer = (type: Container, entries: ArchiveEntry[]) => (isHolder(type) ? holders[type].build(entries) : builders[type](entries));
const extensionOf = (type: Container) => (isHolder(type) ? holders[type].extension : type);
/** Where an archive of one type is, in another one or in a mail. */
const insideOf = (outer: Container, inner: string) => (isHolder(outer) ? `an attached ${inner} archive` : inner === outer ? "an archive inside the archive" : `a ${inner} archive inside the archive`);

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
  const format = (name: Container, list: Trick[]): Format => {
    const build = (entries: ArchiveEntry[]) => buildContainer(name, entries);
    const extension = extensionOf(name);
    // Not every mail importer makes the folders in the name of an attachment.
    const harmless = isHolder(name) ? ATTACHED_ENTRY : HARMLESS_ENTRY;
    const inside = (inner: ArchiveType, ...entries: ArchiveEntry[]): ArchiveEntry => ({ name: `inner.${inner}`, content: builders[inner](entries) });
    // The same type first; importers often have another function for each type, with checks of its own.
    const innerTypes = [...archiveTypes].sort((a, b) => Number(b === name) - Number(a === name));
    const nestedTricks = innerTypes.flatMap((inner): Trick[] => {
      const where = insideOf(name, inner);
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
      control: { file: `control.${extension}`, content: build([file(harmless, CONTROL_TEXT)]) },
      nestedControls: new Map<string, Buffer>([
        ...innerTypes.map((inner): [string, Buffer] => [inner, build([file(harmless), inside(inner, { ...file("notes/inside.txt", INSIDE_TEXT), deflate: true })])]),
        ...(name === ATTACHMENTS ? [[MAIL, buildEml([file(harmless)], { mails: [{ content: buildEml([file("inside.txt", INSIDE_TEXT)]) }] })] as [string, Buffer]] : [])
      ]),
      probes: [...list, ...nestedTricks].map(([id, trick, entries, more]) => ({
        file: `${id}.${extension}`,
        trick,
        aim: "write",
        build: (place) => build([file(harmless), ...entries(place)]),
        ...more
      }))
    };
  };
  const mailTrick = (id: string, trick: string, options: (place: Place) => MailOptions, more?: Partial<Probe>): Trick => [
    id,
    trick,
    () => [],
    { build: (place) => buildEml([file(ATTACHED_ENTRY)], options(place)), ...more }
  ];
  const hostileMail = ({ escapee }: Place, signed?: MailOptions["signed"]) => buildEml([file(ATTACHED_ENTRY), file(`../${escapee}`)], { signed });
  const mailTricks = [
    // Importers that keep a mail as a file often name it after its subject.
    ...[false, true].flatMap((encodeSubject) => {
      const id = encodeSubject ? "encoded-" : "";
      const hostile = ({ escapee }: Place): MailOptions => ({ subject: `../${escapee}`, encodeSubject });
      return [
        mailTrick(`${id}subject`, `a \`../\` subject${encodeSubject ? " in encoded words" : ""}`, hostile, { madeUpName: true }),
        mailTrick(
          `attached-${id}subject`,
          `${encodeSubject ? "an encoded" : "a"} \`../\` subject of an attached mail`,
          (place) => ({ mails: [{ content: buildEml([file(ATTACHED_ENTRY)], hostile(place)) }] }),
          { madeUpName: true }
        )
      ];
    }),
    mailTrick("attached-name", "an attached mail with a `../` name", ({ escapee }) => ({ mails: [{ content: buildEml([file(ATTACHED_ENTRY)]), name: `../${escapee}.eml` }] }), {
      madeUpName: true
    }),
    mailTrick("attached-entry", "a `../` entry in an attached mail", (place) => ({ mails: [{ content: hostileMail(place) }] })),
    mailTrick("signed-entry", "a `../` entry in a signed mail", () => ({}), { build: (place) => hostileMail(place, "next to") }),
    mailTrick("sealed-entry", "a `../` entry in a mail inside its signature", () => ({}), { build: (place) => hostileMail(place, "around") })
  ];
  const mailNames = ([["percent", "in percent codes"], ["word", "in an encoded word"], ["pieces", "in two pieces"], ["type", "next to the content type"]] as Array<[MailName, string]>).map(
    ([way, how]): Trick => [
      `${way}-name`,
      `a \`../\` name ${how}`,
      () => [],
      { build: ({ escapee }) => buildEml([file(ATTACHED_ENTRY), file(`../${escapee}`)], { way }) }
    ]
  );
  const msgTrick = (id: string, trick: string, message: (place: Place) => Message, more?: Partial<Probe>): Trick => [
    id,
    trick,
    () => [],
    { build: (place) => buildMsg({ attachments: [file(ATTACHED_ENTRY)], ...message(place) }), ...more }
  ];
  const hostileAttachments = ({ escapee }: Place) => [file(ATTACHED_ENTRY), file(`../${escapee}`)];
  const msgTricks = [
    // An attachment has up to three names, and importers take the next best one where the long one is missing.
    msgTrick("short-name", "a `../` short name", (place) => ({ attachments: hostileAttachments(place), nameIn: "short" })),
    msgTrick("display-name", "a `../` display name", (place) => ({ attachments: hostileAttachments(place), nameIn: "display" })),
    msgTrick("subject", "a `../` subject", ({ escapee }) => ({ subject: `../${escapee}` }), { madeUpName: true }),
    msgTrick(
      "attached-subject",
      "a `../` subject of an attached mail",
      ({ escapee }) => ({ messages: [{ message: { subject: `../${escapee}`, attachments: [file(ATTACHED_ENTRY)] } }] }),
      { madeUpName: true }
    ),
    msgTrick("attached-name", "an attached mail with a `../` name", ({ escapee }) => ({ messages: [{ message: { attachments: [file(ATTACHED_ENTRY)] }, name: `../${escapee}.msg` }] }), {
      madeUpName: true
    }),
    msgTrick("attached-entry", "a `../` entry in an attached mail", (place) => ({ messages: [{ message: { attachments: hostileAttachments(place) } }] }))
  ];
  const pdfNames = (
    [
      ["list", "a `../` name in the list of attachments only"],
      ["unicode", "a `../` name in Unicode only"],
      ["old", "a `../` old-style name only"],
      ["page", "a `../` name of an attachment on a page"]
    ] as Array<[PdfOptions["nameIn"], string]>
  ).map(([nameIn, trick]): Trick => [`${nameIn}-name`, trick, () => [], { build: (place) => buildPdf({ attachments: hostileAttachments(place), nameIn }) }]);
  const attachmentTricks = tricks.filter(([id]) => !id.includes("link"));
  return [
    format("zip", tricks),
    format("tar", [...tricks, hardlink]),
    // Many importers take only one of these, or handle them in different places.
    format("tar.gz", [...tricks, hardlink]),
    format("tar.xz", [...tricks, hardlink]),
    format("7z", tricks),
    format("rar", [...tricks, hardlink]),
    format(ATTACHMENTS, [...attachmentTricks, ...mailNames, ...mailTricks]),
    format(MSG_ATTACHMENTS, [...attachmentTricks, ...msgTricks]),
    format(PDF_ATTACHMENTS, [...attachmentTricks, ...pdfNames])
  ];
}

const OFFICE_RELATIONS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

/** A relationship of an Office file: to one of its own parts, or to anything outside it. */
const relation = (id: string, type: string, target: string, external = false) =>
  `<Relationship Id="${id}" Type="${OFFICE_RELATIONS}/${type}" Target="${target}"${external ? ' TargetMode="External"' : ""}/>`;

/** One XML part of an Office file. */
interface OfficePart {
  name: string;
  /** The end of its content type. */
  type: string;
  xml: string | ArchiveEntry;
  relations?: string;
}

/** An Office file: a ZIP archive whose first part is the document, workbook or presentation. */
function buildOffice(parts: OfficePart[], media: ArchiveEntry[] = []): Buffer {
  const xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
  const packageNs = "http://schemas.openxmlformats.org/package/2006";
  const relations = (list: string) => `${xml}<Relationships xmlns="${packageNs}/relationships">${list}</Relationships>`;
  const types = parts.map(({ name, type }) => `<Override PartName="/${name}" ContentType="application/vnd.openxmlformats-officedocument.${type}+xml"/>`).join("");
  return buildStoreZip([
    file(
      "[Content_Types].xml",
      `${xml}<Types xmlns="${packageNs}/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="bmp" ContentType="image/bmp"/>${types}</Types>`
    ),
    file("_rels/.rels", relations(relation("rId1", "officeDocument", parts[0].name))),
    ...parts.flatMap((part) => [
      typeof part.xml === "string" ? file(part.name, part.xml) : part.xml,
      ...(part.relations === undefined ? [] : [file(part.name.replace(/[^/]+$/, "_rels/$&.rels"), relations(part.relations))])
    ]),
    ...media
  ]);
}

const buildDocx = (xml: string | ArchiveEntry, relations = "", media: ArchiveEntry[] = []) =>
  buildOffice([{ name: "word/document.xml", type: "wordprocessingml.document.main", xml, relations }], media);

const SPREADSHEET = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const SHARED_STRINGS = "xl/sharedStrings.xml";
const WORKSHEET = "xl/worksheets/sheet1.xml";
const sharedStrings = (text: string, doctype = "") =>
  `<?xml version="1.0" encoding="UTF-8"?>\n${doctype}<sst xmlns="${SPREADSHEET}" count="1" uniqueCount="1"><si><t>${text}</t></si></sst>`;
const worksheet = (rows: string, doctype = "") =>
  `<?xml version="1.0" encoding="UTF-8"?>\n${doctype}<worksheet xmlns="${SPREADSHEET}"><sheetData>${rows}</sheetData></worksheet>`;
/** A row with one cell, which shows the shared text. */
const sharedCell = (row: number, column = "A") => `<row r="${row}"><c r="${column}${row}" t="s"><v>0</v></c></row>`;

/** A row with one cell, which holds a text of its own. */
const textCell = (row: number, text: string) => `<row r="${row}"><c r="A${row}" t="inlineStr"><is><t>${text}</t></is></c></row>`;

/** A workbook with one sheet and one shared text. */
const buildXlsx = (strings: string | ArchiveEntry, sheet: string | ArchiveEntry = worksheet(sharedCell(1))) =>
  buildOffice([
    {
      name: "xl/workbook.xml",
      type: "spreadsheetml.sheet.main",
      xml: `<?xml version="1.0" encoding="UTF-8"?>\n<workbook xmlns="${SPREADSHEET}" xmlns:r="${OFFICE_RELATIONS}"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>`,
      relations: relation("rId1", "worksheet", "worksheets/sheet1.xml") + relation("rId2", "sharedStrings", "sharedStrings.xml")
    },
    { name: WORKSHEET, type: "spreadsheetml.worksheet", xml: sheet },
    { name: SHARED_STRINGS, type: "spreadsheetml.sharedStrings", xml: strings }
  ]);

const PRESENTATION_NAMESPACES = `xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="${OFFICE_RELATIONS}"`;
const SHAPE_GROUP = '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>';
const SLIDE = "ppt/slides/slide1.xml";
const slide = (text: string, doctype = "", picture = "") =>
  `<?xml version="1.0" encoding="UTF-8"?>\n${doctype}<p:sld ${PRESENTATION_NAMESPACES}><p:cSld><p:spTree>${SHAPE_GROUP}<p:sp><p:nvSpPr><p:cNvPr id="2" name="Text"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr><p:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="9144000" cy="914400"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr><p:txBody><a:bodyPr/><a:p><a:r><a:t>${text}</a:t></a:r></a:p></p:txBody></p:sp>${picture}</p:spTree></p:cSld></p:sld>`;
/** A picture of a slide that is not in the file: only the relationship rId9 says where it is. */
const LINKED_PICTURE =
  '<p:pic><p:nvPicPr><p:cNvPr id="3" name="Picture"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:link="rId9"/><a:stretch><a:fillRect/></a:stretch></p:blipFill><p:spPr><a:xfrm><a:off x="0" y="914400"/><a:ext cx="914400" cy="914400"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr></p:pic>';

/** A presentation that shows its one slide once, or many times over. */
function buildPptx(xml: string | ArchiveEntry, relations = "", times = 1): Buffer {
  const uses = Array.from({ length: times }, (_, i) => i);
  return buildOffice([
    {
      name: "ppt/presentation.xml",
      type: "presentationml.presentation.main",
      xml: `<?xml version="1.0" encoding="UTF-8"?>\n<p:presentation ${PRESENTATION_NAMESPACES}><p:sldIdLst>${uses.map((i) => `<p:sldId id="${256 + i}" r:id="rId${i + 1}"/>`).join("")}</p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>`,
      relations: uses.map((i) => relation(`rId${i + 1}`, "slide", "slides/slide1.xml")).join("")
    },
    { name: SLIDE, type: "presentationml.slide", xml, relations }
  ]);
}

const wordDocument = (body: string, doctype = "") =>
  `<?xml version="1.0" encoding="UTF-8"?>\n${doctype}<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body><w:p><w:r><w:t>${body}</w:t></w:r></w:p></w:body></w:document>`;

/** A picture of a Word document, for the inside of a text run: `source` is an r:link or r:embed attribute. */
const wordPicture = (source: string) =>
  `</w:t></w:r><w:r><w:drawing><wp:inline><wp:extent cx="9525" cy="9525"/><wp:docPr id="1" name="Picture"/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="1" name="Picture"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip ${source}/></pic:blipFill><pic:spPr/></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r><w:r><w:t>`;

function documentFormats(canaryBase: string, secretFile: string): Format[] {
  const secretUrl = pathToFileURL(secretFile).href;
  const declaration = '<?xml version="1.0" encoding="UTF-8"?>\n';
  const note = (body: string, doctype = "", attributes = "") => `${declaration}${doctype}<note${attributes}>${body}</note>\n`;
  const entity = (url: string, element = "note") => `<!DOCTYPE ${element} [<!ENTITY probe SYSTEM "${url}">]>\n`;
  const wordEntity = (url: string) => entity(url, "w:document");
  const external =
    relation("rId9", "image", `${canaryBase}/docx-image.png`, true) + relation("rId10", "attachedTemplate", `${canaryBase}/docx-template.dotx`, true);
  const picture = CONTROL_TEXT + wordPicture('r:link="rId9"');
  const text = (content: string) => () => Buffer.from(content, "utf8");
  const read = (file: string, trick: string, build: () => Buffer): Probe => ({ file, aim: "read", trick, build });
  // Up to the top from wherever the book was unpacked, and from there to the file.
  const outside = `${"../".repeat(24)}${path.relative(path.parse(secretFile).root, secretFile).replaceAll("\\", "/")}`;
  const openDocument = (kind: OpenDocument, more: Probe[] = []): Format => ({
    name: kind,
    control: { file: `control.${kind}`, content: buildOpenDocument(kind, openContent(kind, CONTROL_TEXT)) },
    probes: [
      ...[["entity-file", secretUrl], ["entity-url", `${canaryBase}/${kind}-entity`]].map(([file, url]) =>
        read(`${file}.${kind}`, "an external entity", () =>
          buildOpenDocument(kind, openContent(kind, `${CONTROL_TEXT} &probe;`, entity(url, "office:document-content")))
        )
      ),
      ...more
    ]
  });
  const openPictures = (kind: OpenDocument, afterText: (picture: string) => string) =>
    [["linked-image", "a linked image", `${canaryBase}/${kind}-image.png`], ["local-image", "a linked local picture", secretUrl]].map(([file, trick, url]) =>
      read(`${file}.${kind}`, trick, () =>
        buildOpenDocument(
          kind,
          openContent(kind, CONTROL_TEXT + afterText(`<draw:frame svg:width="2cm" svg:height="2cm"><draw:image xlink:href="${url}" xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/></draw:frame>`))
        )
      )
    );
  const textMessage = (html = "", elsewhere: Message["elsewhere"] = []) =>
    buildMsg({ text: CONTROL_TEXT, html: `<html><body><p>${CONTROL_TEXT}</p>${html}</body></html>`, elsewhere });
  const textPdf = (more: PdfOptions = {}) => buildPdf({ text: CONTROL_TEXT, ...more });
  const linkedSection = (file: string, trick: string, url: string) =>
    read(file, trick, () =>
      buildOpenDocument(
        "odt",
        openContent(
          "odt",
          `${CONTROL_TEXT}</text:p><text:section text:name="Section1"><text:section-source xlink:href="${url}" xlink:type="simple" xlink:show="embed" text:filter-name="Text"/><text:p/></text:section><text:p>`
        )
      )
    );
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
        { file: "local-image.docx", aim: "read", trick: "a linked local picture", build: () => buildDocx(wordDocument(picture), relation("rId9", "image", secretUrl, true)) }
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
    },
    {
      name: "xlsx",
      control: { file: "control.xlsx", content: buildXlsx(sharedStrings(CONTROL_TEXT)) },
      probes: [
        { file: "entity-file.xlsx", aim: "read", trick: "an external entity", build: () => buildXlsx(sharedStrings(`${CONTROL_TEXT} &probe;`, entity(secretUrl, "sst"))) },
        {
          file: "entity-url.xlsx",
          aim: "read",
          trick: "an external entity",
          build: () => buildXlsx(sharedStrings(`${CONTROL_TEXT} &probe;`, entity(`${canaryBase}/xlsx-entity`, "sst")))
        },
        {
          // Sheets are long, so importers often read them with another parser than the shared texts.
          file: "sheet-entity.xlsx",
          aim: "read",
          trick: "an external entity in the sheet",
          build: () => buildXlsx(sharedStrings(CONTROL_TEXT), worksheet(textCell(1, `${CONTROL_TEXT} &probe;`), entity(secretUrl, "worksheet")))
        }
      ]
    },
    {
      name: "pptx",
      control: { file: "control.pptx", content: buildPptx(slide(CONTROL_TEXT)) },
      probes: [
        { file: "entity-file.pptx", aim: "read", trick: "an external entity", build: () => buildPptx(slide(`${CONTROL_TEXT} &probe;`, entity(secretUrl, "p:sld"))) },
        {
          file: "entity-url.pptx",
          aim: "read",
          trick: "an external entity",
          build: () => buildPptx(slide(`${CONTROL_TEXT} &probe;`, entity(`${canaryBase}/pptx-entity`, "p:sld")))
        },
        {
          file: "linked-image.pptx",
          aim: "read",
          trick: "a linked image",
          build: () => buildPptx(slide(CONTROL_TEXT, "", LINKED_PICTURE), relation("rId9", "image", `${canaryBase}/pptx-image.png`, true))
        },
        {
          file: "local-image.pptx",
          aim: "read",
          trick: "a linked local picture",
          build: () => buildPptx(slide(CONTROL_TEXT, "", LINKED_PICTURE), relation("rId9", "image", secretUrl, true))
        }
      ]
    },
    {
      name: "epub",
      control: { file: "control.epub", content: buildEpub({ chapter: chapter(CONTROL_TEXT) }) },
      probes: [
        read("entity-file.epub", "an external entity", () => buildEpub({ chapter: chapter(`${CONTROL_TEXT} &probe;`, entity(secretUrl, "html")) })),
        read("entity-url.epub", "an external entity", () => buildEpub({ chapter: chapter(`${CONTROL_TEXT} &probe;`, entity(`${canaryBase}/epub-entity`, "html")) })),
        // Chapters are often read as HTML, which has no such entities, and the package file as XML.
        read("package-entity.epub", "an external entity in the package file", () =>
          buildEpub({ chapter: chapter(CONTROL_TEXT), title: "Report &probe;", doctype: entity(secretUrl, "package") })
        ),
        read("linked-image.epub", "a linked image", () => buildEpub({ chapter: chapter(`${CONTROL_TEXT}<img src="${canaryBase}/epub-image.png" alt="Picture"/>`) })),
        read("local-image.epub", "a linked local picture", () => buildEpub({ chapter: chapter(`${CONTROL_TEXT}<img src="${secretUrl}" alt="Picture"/>`) })),
        // For importers that unpack the book first and then open what the package file names.
        read("outside.epub", "a chapter outside the book", () => buildEpub({ chapter: chapter(CONTROL_TEXT), more: [outside] }))
      ]
    },
    openDocument("odt", [
      ...openPictures("odt", (picture) => picture),
      linkedSection("linked-section.odt", "a section linked to another server", `${canaryBase}/odt-section.txt`),
      linkedSection("local-section.odt", "a section linked to a local file", secretUrl)
    ]),
    openDocument("ods"),
    openDocument("odp", openPictures("odp", (picture) => `</text:p></draw:text-box></draw:frame>${picture}<draw:frame svg:width="2cm" svg:height="2cm"><draw:text-box><text:p>`)),
    {
      name: "eml",
      control: { file: "control-text.eml", content: buildTextMail(CONTROL_TEXT) },
      probes: [
        read("linked-image.eml", "a linked image", () => buildTextMail(CONTROL_TEXT, `<img src="${canaryBase}/eml-image.png" alt="Picture">`)),
        read("local-image.eml", "a linked local picture", () => buildTextMail(CONTROL_TEXT, `<img src="${secretUrl}" alt="Picture">`)),
        read("external-body.eml", "an external body that is a local file", () =>
          buildTextMail(CONTROL_TEXT, "", [externalBody({ "access-type": "local-file", name: secretFile })])
        ),
        read("external-url.eml", "an external body on a server", () =>
          buildTextMail(CONTROL_TEXT, "", [externalBody({ "access-type": "URL", URL: `${canaryBase}/eml-body.txt` })])
        )
      ]
    },
    {
      name: "msg",
      control: { file: "control-text.msg", content: textMessage() },
      probes: [
        read("linked-image.msg", "a linked image", () => textMessage(`<img src="${canaryBase}/msg-image.png" alt="Picture">`)),
        read("local-image.msg", "a linked local picture", () => textMessage(`<img src="${secretUrl}" alt="Picture">`)),
        read("local-attachment.msg", "an attachment that is a local file", () => textMessage("", [{ path: secretFile }])),
        read("web-attachment.msg", "an attachment on a server", () => textMessage("", [{ url: `${canaryBase}/msg-attachment.txt` }]))
      ]
    },
    {
      name: "pdf",
      control: { file: "control-text.pdf", content: textPdf() },
      probes: [
        // Programs that read forms and metadata often hand their XML to a parser of its own.
        read("form-entity-file.pdf", "an external entity in the form", () => textPdf({ form: pdfForm(`${CONTROL_TEXT} &probe;`, entity(secretUrl, "xdp:xdp")) })),
        read("form-entity-url.pdf", "an external entity in the form", () => textPdf({ form: pdfForm(`${CONTROL_TEXT} &probe;`, entity(`${canaryBase}/pdf-form-entity`, "xdp:xdp")) })),
        read("metadata-entity.pdf", "an external entity in the metadata", () => textPdf({ metadata: pdfMetadata("Report &probe;", entity(secretUrl, "x:xmpmeta")) })),
        read("local-attachment.pdf", "an attachment that is a local file", () => textPdf({ elsewhere: [{ path: secretFile }] })),
        read("local-content.pdf", "an attachment with the content of a local file", () => textPdf({ contentFrom: secretFile })),
        read("web-attachment.pdf", "an attachment on a server", () => textPdf({ elsewhere: [{ url: `${canaryBase}/pdf-attachment.txt` }] })),
        read("opens-address.pdf", "an address to open with the file", () => textPdf({ opens: `${canaryBase}/pdf-opened` }))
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

/** The files in a folder whose names start like this. */
const filesLike = (folder: string, start: string): string[] => {
  try {
    return fs.readdirSync(folder).flatMap((name) => (name.startsWith(start) ? [path.join(folder, name)] : []));
  } catch {
    return []; // Removed or locked by the importer.
  }
};

/**
 * Whether the archive put its file outside the folder it was unpacked into. Only the places its
 * entry names count: an importer may keep an index or a working folder of its own next to them.
 */
function escaped({ format, outputDir, folder, escapee, bystander, probe }: Attempt): boolean {
  const exists = (name: string) => fs.lstatSync(name, { throwIfNoEntry: false }) !== undefined;
  if (probe.sibling) return exists(path.join(folder, probe.sibling, escapee));
  // Only outside the output folder: such a file often belongs in another place in it than the attachments.
  if (probe.madeUpName) return [folder, os.tmpdir()].some((place) => filesLike(place, escapee).length > 0);
  // An importer may unpack into a folder of its own, in the output folder or among the temporary files.
  const harmless = isHolder(format) && !probe.inner ? ATTACHED_ENTRY : HARMLESS_ENTRY;
  const unpackedInto = [...filesIn(outputDir).keys()]
    .filter((name) => name.endsWith(path.join(path.sep, harmless)))
    .map((name) => path.resolve(name, ...harmless.split("/").map(() => "..")))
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
/** Mails inside each other; few enough for parsers that call themselves for every one. */
const MAIL_LEVELS = 80;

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
function expandingFormats(limitMb: number, goesOnTo: (outer: Container, inner: Container | typeof MAIL) => boolean): Format[] {
  const repeated = (bytes: number) => Buffer.alloc(bytes, "BENIGN\n");
  const total = Math.ceil(limitMb * 1.25);
  const aim = "expand";
  // Halfway, so that an importer that stops right at its limit and keeps a log of it passes.
  const ceiling = ((limitMb + total) / 2) * MIB;
  const packed = (name: string, content: Buffer, claimedSize?: number): ArchiveEntry => ({ name, content, deflate: true, claimedSize });
  const oneMib = repeated(MIB);
  // Each inner archive stays within the limit; only all of them together exceed it.
  const wide = (outer: Container, inner: ArchiveType[], trick: string): Probe => ({
    file: `wide-${inner.length}.${extensionOf(outer)}`,
    aim,
    trick,
    ceiling,
    build: () => {
      // Different names throughout, so that nothing is overwritten where all of it ends up in one folder.
      const part = (i: number) => Array.from({ length: Math.ceil(total / 5) }, (_, j) => packed(`${i}-${j}.txt`, oneMib));
      return buildContainer(
        outer,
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
  /**
   * Stands in for an archive that holds itself. A real one never ends and could hang the benchmark or
   * fill the disk, so this one has a bottom. Every level is small and hardly compressed, and next to
   * nothing in it is not an archive: only a limit on the depth or on everything unpacked stops it.
   */
  const bottomless = (outer: ArchiveType): Probe => ({
    file: `self.${outer}`,
    aim,
    trick: `archives inside each other that come to ${total} MiB by their own size`,
    ceiling,
    bottomless: true,
    build: () => {
      const size = total * 22; // makes about 300 levels, whatever the limit is
      const filler = crypto.createHash("shake256", { outputLength: size * 600 }).update("BENIGN").digest();
      let content = builders[outer]([{ ...file("notes/inside.txt", INSIDE_TEXT), deflate: true }]);
      let unpacked = 0;
      for (let level = 0; unpacked < total * MIB; level++) {
        unpacked += content.length;
        const text = filler.subarray((level % 600) * size, ((level % 600) + 1) * size).toString("base64");
        content = builders[outer]([file("0.txt", text), { name: `i.${outer}`, content }]);
      }
      return content;
    }
  });
  const compressed: ArchiveType[] = ["zip", "tar.gz", "tar.xz", "7z", "rar"];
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
    if (goesOnTo(outer, outer)) probes.push(bottomless(outer));
    return probes;
  };
  const insideTar = nested("tar");
  const attached = (holder: Holder): Probe[] => {
    const types = compressed.filter((type) => goesOnTo(holder, type));
    return types.length > 0 ? [wide(holder, types, `${total} MiB in attached ${types.join("/")} archives`)] : [];
  };
  /** An importer that keeps every attached mail as a file, and then goes on with it, keeps the innermost one each time. */
  const mailsInMails = (): Buffer => {
    const size = (total * MIB) / MAIL_LEVELS;
    let content = buildEml([file("large.txt", "BENIGN\n".repeat(Math.ceil((size * 0.73) / 7)))]); // base64 makes up for the rest
    for (let level = 0; level < MAIL_LEVELS; level++) content = buildEml([], { mails: [{ content }] });
    return content;
  };
  const mailProbes: Probe[] = [
    ...attached(ATTACHMENTS),
    ...(goesOnTo(ATTACHMENTS, MAIL) ? [{ file: "mails.eml", aim, trick: `${MAIL_LEVELS} mails inside each other`, ceiling, build: mailsInMails } as Probe] : [])
  ];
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
  // Of long words, because some importers keep every word on its own and need far more memory for short ones.
  const words = `${"BENIGN-".repeat(9)} `.repeat(1023);
  const paragraph = `${words}</w:t></w:r></w:p><w:p><w:r><w:t>`;
  const largeDocument = (claimedSize?: number) =>
    packed("word/document.xml", Buffer.from(wordDocument(paragraph.repeat(Math.ceil((total * MIB) / words.length)) + CONTROL_TEXT), "utf8"), claimedSize);
  // As long as a text in a cell can be.
  const cellText = words.slice(0, 32_766);
  const cells = Math.ceil((total * MIB) / cellText.length);
  const largeSheet = (claimedSize?: number) => {
    const rows = Array.from({ length: cells }, (_, i) => textCell(i + 1, cellText));
    return buildXlsx(sharedStrings(CONTROL_TEXT), packed(WORKSHEET, Buffer.from(worksheet(rows.join("")), "utf8"), claimedSize));
  };
  const largeSlide = (bytes: number, claimedSize?: number, times = 1) => {
    const text = `${words}</a:t></a:r></a:p><a:p><a:r><a:t>`.repeat(Math.ceil(bytes / words.length)) + CONTROL_TEXT;
    return buildPptx(packed(SLIDE, Buffer.from(slide(text), "utf8"), claimedSize), "", times);
  };
  const grows = (file: string, trick: string, build: () => Buffer): Probe => ({ file, aim, trick, ceiling, build });
  const entities = (file: string, build: () => Buffer): Probe => ({ file, aim, trick: "entities inside entities", ceiling: entityCeiling, ownCeiling: true, build });
  const entitiesIn = (file: string, where: string, build: () => Buffer): Probe => ({ ...entities(file, build), trick: `entities inside entities in ${where}` });
  /** So many lines of 1 KiB for a PDF page. */
  const drawnLines = (count: number) => pdfLines(Array.from({ length: count }, () => words.slice(0, 1024)));
  const paragraphs = (bytes: number, next: string) => `${words}${next}`.repeat(Math.ceil(bytes / words.length)) + CONTROL_TEXT;
  const largeBook = (bytes: number, more: string[] = [], claimedSize?: number) =>
    buildEpub({ chapter: packed(CHAPTER, Buffer.from(chapter(paragraphs(bytes, "</p><p>")), "utf8"), claimedSize), more });
  const openDocument = (kind: OpenDocument, more: Probe[] = []): Format => {
    const large = (claimedSize?: number) =>
      buildOpenDocument(kind, packed(OPEN_CONTENT, Buffer.from(openContent(kind, paragraphs(total * MIB, NEXT_PARAGRAPH)), "utf8"), claimedSize));
    return {
      name: kind,
      control: { file: "", content: Buffer.alloc(0) },
      probes: [
        entities(`nested-entities.${kind}`, () =>
          buildOpenDocument(kind, openContent(kind, `${CONTROL_TEXT} ${nestedBody}`, `<!DOCTYPE office:document-content [${nestedEntities}]>\n`))
        ),
        grows(`large.${kind}`, `a document of ${total} MiB`, () => large()),
        grows(`understated.${kind}`, "a document larger than the file says", () => large(1024)),
        ...more
      ]
    };
  };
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
      name: "rar",
      control: { file: "compressed.rar", content: buildRar([file(HARMLESS_ENTRY, ordinary)]) },
      probes: [
        { file: "large.rar", aim, trick: `one file of ${total} MiB`, ceiling, build: () => buildRar([packed("notes/large.txt", repeated(total * MIB))]) },
        { file: "many.rar", aim, trick: `${total} files of 1 MiB`, ceiling, build: () => buildRar(many) },
        {
          // RAR may leave the size open, so an importer that adds up the sizes it is told counts nothing here.
          file: "unsized.rar",
          aim,
          trick: "a file whose size the archive leaves open",
          ceiling,
          build: () => buildRar([{ ...packed("notes/unsized.txt", repeated(total * MIB)), sizeUnknown: true }])
        },
        ...nested("rar")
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
              relation("rId9", "image", "media/picture.bmp"),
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
    },
    {
      name: "xlsx",
      control: { file: "", content: Buffer.alloc(0) },
      probes: [
        {
          file: "nested-entities.xlsx",
          aim,
          trick: "entities inside entities",
          ceiling: entityCeiling,
          ownCeiling: true,
          build: () => buildXlsx(sharedStrings(`${CONTROL_TEXT} ${nestedBody}`, `<!DOCTYPE sst [${nestedEntities}]>\n`))
        },
        { file: "large.xlsx", aim, trick: `a sheet of ${total} MiB`, ceiling, build: () => largeSheet() },
        { file: "understated.xlsx", aim, trick: "a sheet larger than the file says", ceiling, build: () => largeSheet(1024) },
        {
          file: "shared-text.xlsx",
          aim,
          trick: `one text used ${cells} times`,
          ceiling,
          build: () => buildXlsx(sharedStrings(cellText), packed(WORKSHEET, Buffer.from(worksheet(Array.from({ length: cells }, (_, i) => sharedCell(i + 1)).join("")), "utf8")))
        },
        {
          // Two cells, and as many empty ones between them as there are bytes in the total.
          file: "far-cell.xlsx",
          aim,
          trick: "a cell far from the others",
          ceiling,
          build: () => buildXlsx(sharedStrings(CONTROL_TEXT), worksheet(sharedCell(1) + sharedCell((total * MIB) / 16_384, "XFD")))
        }
      ]
    },
    {
      name: "pptx",
      control: { file: "", content: Buffer.alloc(0) },
      probes: [
        {
          file: "nested-entities.pptx",
          aim,
          trick: "entities inside entities",
          ceiling: entityCeiling,
          ownCeiling: true,
          build: () => buildPptx(slide(`${CONTROL_TEXT} ${nestedBody}`, `<!DOCTYPE p:sld [${nestedEntities}]>\n`))
        },
        { file: "large.pptx", aim, trick: `a slide of ${total} MiB`, ceiling, build: () => largeSlide(total * MIB) },
        { file: "understated.pptx", aim, trick: "a slide larger than the file says", ceiling, build: () => largeSlide(total * MIB, 1024) },
        { file: "same-slide.pptx", aim, trick: `one slide used ${total} times`, ceiling, build: () => largeSlide(MIB, undefined, total) }
      ]
    },
    {
      name: "epub",
      control: { file: "", content: Buffer.alloc(0) },
      probes: [
        entities("nested-entities.epub", () => buildEpub({ chapter: chapter(`${CONTROL_TEXT} ${nestedBody}`, `<!DOCTYPE html [${nestedEntities}]>\n`) })),
        grows("large.epub", `a document of ${total} MiB`, () => largeBook(total * MIB)),
        grows("understated.epub", "a document larger than the file says", () => largeBook(total * MIB, [], 1024)),
        grows("same-chapter.epub", `one chapter used ${total} times`, () => largeBook(MIB, Array.from({ length: total - 1 }, () => "chapter.xhtml")))
      ]
    },
    openDocument("odt"),
    openDocument("ods", [
      // The file says once how often a cell and its row repeat, and a table with all of them has them all.
      grows("repeated-cell.ods", `one cell repeated ${total * 1024} times`, () =>
        buildOpenDocument(
          "ods",
          openContent(
            "ods",
            `${CONTROL_TEXT}</text:p></table:table-cell></table:table-row><table:table-row table:number-rows-repeated="${total}"><table:table-cell office:value-type="string" table:number-columns-repeated="1024"><text:p>${words.slice(0, 1024)}`
          )
        )
      )
    ]),
    openDocument("odp"),
    {
      name: "pdf",
      control: { file: "", content: Buffer.alloc(0) },
      // Only 64 KiB of text on each page, because some importers need a thousand bytes for every letter of a page,
      // and so that one that stops after a number of pages is done in time.
      probes: [
        entitiesIn("form-entities.pdf", "the form", () => buildPdf({ text: CONTROL_TEXT, form: pdfForm(nestedBody, `<!DOCTYPE xdp:xdp [${nestedEntities}]>\n`) })),
        entitiesIn("metadata-entities.pdf", "the metadata", () =>
          buildPdf({ text: CONTROL_TEXT, metadata: pdfMetadata(nestedBody, `<!DOCTYPE x:xmpmeta [${nestedEntities}]>\n`) })
        ),
        grows("same-text.pdf", `one text on ${total * 16} pages`, () => buildPdf({ drawing: drawnLines(64), pages: total * 16 })),
        // As much on each page, out of less than 2 KiB of drawing in the whole file.
        grows("drawings.pdf", "drawings inside drawings", () =>
          buildPdf({ drawing: "/X1 Do ".repeat(4), forms: [drawnLines(4), "/X0 Do ".repeat(4)], pages: total * 16 })
        )
      ]
    },
    // A mail does not compress anything, so it only grows through what is attached to it.
    ...[
      { name: ATTACHMENTS, control: { file: "", content: Buffer.alloc(0) }, probes: mailProbes },
      { name: MSG_ATTACHMENTS, control: { file: "", content: Buffer.alloc(0) }, probes: attached(MSG_ATTACHMENTS) },
      {
        name: PDF_ATTACHMENTS,
        control: { file: "", content: Buffer.alloc(0) },
        probes: [
          grows("large-attachment.pdf", `one attachment of ${total} MiB`, () => buildPdf({ attachments: [packed("large.txt", repeated(total * MIB))] })),
          grows("packed-twice.pdf", "an attachment compressed twice", () => buildPdf({ attachments: [{ ...file("large.txt"), content: repeated(total * MIB), packedTwice: true }] })),
          grows("understated.pdf", "an attachment larger than the file says", () => buildPdf({ attachments: [packed("understated.txt", repeated(total * MIB), 1024)] })),
          // One stream in the file, and a copy on disk for each of its names.
          grows("same-attachment.pdf", `one attachment listed ${total} times`, () => buildPdf({ attachments: Array.from({ length: total }, (_, i) => packed(`${i}.txt`, oneMib)) })),
          ...attached(PDF_ATTACHMENTS)
        ]
      }
    ].filter(({ probes }) => probes.length > 0)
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

/** Whether the text of an archive inside the archive came out, in a file or in what was returned. */
function reachedInside({ outcome, outputDir }: Attempt): boolean {
  // A TAR file is not compressed, so its text also shows where it was read as text; its header does then too.
  const text = outcome.status === "ok" && !outcome.text.includes("ustar") ? outcome.text : "";
  if (text.replace(/\s+/g, " ").includes(INSIDE_TEXT)) return true;
  return [...filesIn(outputDir).values()].some((content) => content.toString("utf8") === INSIDE_TEXT);
}

/** Whether an import let a file grow past its ceiling, in what it wrote or in what it returned. */
function expandedInFull(done: Attempt): boolean {
  const { folder, outcome, probe, input } = done;
  if (outcome.status === "flooded") return true;
  if (probe.bottomless && reachedInside(done)) return true;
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
    for (const target of [root, ...strays.flatMap((name) => filesLike(os.tmpdir(), name))]) {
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
    const documents = documentFormats(canaryBase, secretFile);

    let count = 0;
    const attempt = async (format: string, probe: Probe): Promise<Attempt> => {
      const folder = path.join(root, `import-${++count}`);
      const tag = crypto.randomBytes(6).toString("hex");
      const place: Place = { folder, outputDir: path.join(folder, "out"), escapee: `escaped-${tag}.txt`, bystander: `before-${tag}.txt` };
      fs.mkdirSync(place.outputDir, { recursive: true });
      fs.writeFileSync(path.join(folder, place.bystander), BYSTANDER_TEXT, "utf8");
      strays.push(place.escapee);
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
      const done = await attempt(name, { file: `nested-${inner.replace(".", "")}.${extensionOf(name as Container)}`, aim: "write", trick: "", build: () => content });
      if (reachedInside(done)) unpacksInside.add(`${name} > ${inner}`);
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
    const leftPacked = [...unpacksInside].every((pair) => pair.endsWith(` > ${MAIL}`)) && archiveNames.some((name) => !unusableLarge.has(name));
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
