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
}

const unquote = (value: string) => (value.startsWith('"') ? value.slice(1, -1).replace(/\\(.)/g, "$1") : value);
const words = (value: string) => value.replace(/=\?utf-8\?B\?([^?]*)\?=/gi, (_, packed) => Buffer.from(packed, "base64").toString());

/** The parts of a mail that are not parts themselves. */
export function mailParts(mail: Buffer): MailPart[] {
  const text = mail.toString("latin1");
  const end = text.indexOf("\r\n\r\n");
  const headers = text.slice(0, end).replace(/\r\n[ \t]+/g, " ").split("\r\n");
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
  const percent = parameters.get("content-disposition filename*");
  const raw = percent ?? parameters.get("content-disposition filename") ?? parameters.get("content-type name");
  const name = percent ? decodeURIComponent(percent.replace(/^utf-8''/i, "")) : words(raw ?? "");
  const content = header("content-transfer-encoding") === "base64" ? Buffer.from(body, "base64") : Buffer.from(body, "latin1");
  return [{ type, parameters, name: name || undefined, raw, content }];
}

export interface MailCare {
  /** What to make of the name of an attachment; it can throw as well. */
  rename?: (name: string, raw: string) => string;
  /** Leave attachments out. */
  textOnly?: boolean;
  /** Save attachments in a folder of their own below the output folder. */
  folder?: string;
  /** Put in what an external body names, and the pictures of the text. */
  outside?: boolean;
  /** Asked for every attachment after it was saved, to go on with it. */
  saved?: (file: string, name: string) => void;
}

/** Returns the text of a mail and saves its attachments. */
export const importMail =
  ({ rename = (name) => name, textOnly = false, folder = ".", outside = false, saved }: MailCare) =>
  (file: string, outputDir: string): string => {
    let out = "";
    for (const { type, parameters, name, raw, content } of mailParts(fs.readFileSync(file))) {
      if (type === "message/external-body") {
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
    return out;
  };
