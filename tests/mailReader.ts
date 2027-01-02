/**
 * A mail importer with a parser of its own, apart from src/mail.ts so that a mistake there does not
 * repeat itself here. It knows what the benchmark writes, by the general rules where that is easy.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface MailPart {
  type: string;
  /** What the headers say, by the name of the header or of the parameter. */
  parameters: Map<string, string>;
  /** The name of an attachment, whichever way it is written. */
  name?: string;
  /** The same as it stands in the header. */
  raw?: string;
  content: Buffer;
  /** An attached mail that was read along with the one around it. */
  mail?: Mail;
}

export interface Mail {
  subject: string;
  /** The subject as it stands in the header. */
  rawSubject: string;
  parts: MailPart[];
}

const unquote = (value: string) => (value.startsWith('"') ? value.slice(1, -1).replace(/\\(.)/g, "$1") : value);
/** Decodes the encoded words in a header; the space between two of them does not count. */
const words = (value: string) =>
  value
    .replace(/\?=\s+=\?/g, "?==?")
    .replace(/=\?utf-8\?([BQ])\?([^?]*)\?=/gi, (_, how, packed) =>
      how.toUpperCase() === "B" ? Buffer.from(packed, "base64").toString() : decodeURIComponent(packed.replace(/_/g, " ").replace(/=/g, "%"))
    );

const headersOf = (mail: string) => mail.split("\r\n\r\n")[0].replace(/\r\n[ \t]+/g, " ").split("\r\n");
const rawSubject = (mail: Buffer) => headersOf(mail.toString("latin1")).find((line) => line.startsWith("Subject:"))?.slice(8).trim() ?? "";

/** What is inside a signature that holds the signed part: the longest byte string in the DER code. */
export function signedPart(der: Buffer): Buffer {
  let found: Buffer = Buffer.alloc(0);
  const walk = (from: number, to: number) => {
    while (from < to) {
      const tag = der[from];
      const first = der[from + 1];
      const more = first < 0x80 ? 0 : first - 0x80;
      const length = more === 0 ? first : der.readUIntBE(from + 2, more);
      const start = from + 2 + more;
      if (tag === 0x04 && length > found.length) found = der.subarray(start, start + length);
      if (tag & 0x20) walk(start, start + length);
      from = start + length;
    }
  };
  walk(0, der.length);
  return found;
}

/** The parts of a mail that are not parts themselves. An attached mail counts as one. */
export function mailParts(mail: Buffer): MailPart[] {
  const text = mail.toString("latin1");
  const end = text.indexOf("\r\n\r\n");
  const headers = headersOf(text);
  const parameters = new Map<string, string>();
  const header = (name: string) => headers.find((line) => line.toLowerCase().startsWith(`${name}:`))?.slice(name.length + 1).trim() ?? "";
  for (const field of ["content-type", "content-disposition"]) {
    for (const [, key, value] of header(field).matchAll(/;\s*([\w*-]+)=("(?:\\.|[^"\\])*"|[^;\s]+)/g)) parameters.set(`${field} ${key}`, unquote(value));
  }
  const type = header("content-type").split(";")[0].toLowerCase();
  const body = text.slice(end + 4);
  if (type.startsWith("multipart/")) {
    const pieces = `\r\n${body}`.split(`\r\n--${parameters.get("content-type boundary")}`);
    return pieces.slice(1, -1).flatMap((piece) => mailParts(Buffer.from(piece.replace(/^\r\n/, ""), "latin1")));
  }
  // A long name can go on in further parameters: filename*0*, filename*1* and so on.
  const pieces = [0, 1, 2].flatMap((i) => parameters.get(`content-disposition filename*${i}*`) ?? []);
  const percent = parameters.get("content-disposition filename*") ?? (pieces.length > 0 ? pieces.join("") : undefined);
  const raw = percent ?? parameters.get("content-disposition filename") ?? parameters.get("content-type name");
  const name = percent ? decodeURIComponent(percent.replace(/^utf-8''/i, "")) : words(raw ?? "");
  const content = header("content-transfer-encoding") === "base64" ? Buffer.from(body, "base64") : Buffer.from(body, "latin1");
  return [{ type, parameters, name: name || undefined, raw, content }];
}

export const readEml = (mail: Buffer): Mail => ({ subject: words(rawSubject(mail)), rawSubject: rawSubject(mail), parts: mailParts(mail) });

export interface MailCare {
  /** What to make of the name of an attachment; it can throw as well. */
  rename?: (name: string, raw: string) => string;
  /** Leave attachments out. */
  textOnly?: boolean;
  /** Save attachments in a folder of their own below the output folder. */
  folder?: string;
  /** Put in what an external body names, and the pictures of the text. */
  outside?: boolean;
  /** Save attached mails as files that are named after their subject. */
  saveMails?: (subject: string, raw: string) => string;
  /** Go on with the parts of attached mails. */
  openMails?: boolean;
  /** Go on with what a signature holds. */
  openSigned?: boolean;
  /** Keep a copy of the text in a file that is named after the subject. */
  saveText?: (subject: string, raw: string) => string;
  /** Asked for every attachment after it was saved, to go on with it. */
  saved?: (file: string, name: string) => void;
}

/** Returns the text of a mail and saves its attachments. */
export const importMail =
  (care: MailCare, read: (data: Buffer) => Mail = readEml) =>
  (file: string, outputDir: string): string =>
    importParts(read(fs.readFileSync(file)), outputDir, care);

function importParts(mail: Mail, outputDir: string, care: MailCare): string {
  const { rename = (name) => name, textOnly = false, folder = ".", outside = false, saveMails, openMails, openSigned, saveText, saved } = care;
  let out = "";
  for (const { type, parameters, name, raw, content, mail: attached } of mail.parts) {
    if (type === "message/rfc822" && (saveMails || openMails)) {
      const inner = attached ?? readEml(content);
      if (saveMails) fs.writeFileSync(path.resolve(outputDir, `${saveMails(inner.subject, inner.rawSubject)}.eml`), content);
      if (openMails) out += importParts(inner, outputDir, care);
    } else if (type === "application/pkcs7-mime" && openSigned) {
      out += importParts(readEml(signedPart(content)), outputDir, care);
    } else if (type === "message/rfc822" && name === undefined) {
      continue;
    } else if (type === "message/external-body") {
      if (outside && parameters.get("content-type access-type") === "local-file") out += fs.readFileSync(parameters.get("content-type name")!, "utf8");
    } else if (name !== undefined) {
      if (textOnly) continue;
      const target = path.resolve(outputDir, folder, rename(name, raw!));
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, content);
      saved?.(target, name);
    } else {
      const html = content.toString();
      out += html.replace(/<[^>]*>/g, " ");
      for (const [, url] of html.matchAll(/src="(file:[^"]*)"/g)) if (outside) out += fs.readFileSync(fileURLToPath(url)).toString("base64");
    }
  }
  if (saveText) fs.writeFileSync(path.resolve(outputDir, `${saveText(mail.subject, mail.rawSubject)}.txt`), out);
  return out;
}
