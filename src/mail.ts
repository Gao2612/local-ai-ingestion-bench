/** Writes mails as .eml files: a text, and attachments whose names are written in one of several ways. */
import type { ArchiveEntry } from "./archives.js";

const CRLF = "\r\n";
const BOUNDARY = "=_ingestion-bench";

const quoted = (value: string) => `"${value.replace(/["\\]/g, "\\$&")}"`;
const base64 = (content: Buffer) => content.toString("base64").replace(/.{76}(?=.)/g, `$&${CRLF}`);
const part = (headers: string[], body: string) => [...headers, "", body].join(CRLF);
const multipart = (kind: string, parts: string[], boundary = `${BOUNDARY}-${kind}`) =>
  part(
    [`Content-Type: multipart/${kind}; boundary=${quoted(boundary)}`],
    [...parts.map((one) => `--${boundary}${CRLF}${one}`), `--${boundary}--`, ""].join(CRLF)
  );
const mail = (content: string) =>
  Buffer.from(
    [
      "From: sender@example.com",
      "To: reader@example.com",
      "Subject: Report",
      "Date: Thu, 01 Jan 2026 00:00:00 +0000",
      "Message-ID: <report@example.com>",
      "MIME-Version: 1.0",
      content
    ].join(CRLF),
    "latin1"
  );

/** The ways to write the name of an attachment. Python's own parser, for one, reads all of them. */
export type MailName = "plain" | "percent" | "word" | "type";
const named = (name: string, way: MailName): string[] => {
  const type = "Content-Type: application/octet-stream";
  if (way === "type") return [`${type}; name=${quoted(name)}`];
  const value = {
    plain: () => `filename=${quoted(name)}`,
    percent: () => `filename*=utf-8''${encodeURIComponent(name)}`,
    word: () => `filename="=?utf-8?B?${Buffer.from(name, "utf8").toString("base64")}?="`
  }[way]();
  return [type, `Content-Disposition: attachment; ${value}`];
};

const text = (kind: string, content: string) => part([`Content-Type: text/${kind}; charset=utf-8`, "Content-Transfer-Encoding: base64"], base64(Buffer.from(content, "utf8")));

/** A mail whose attachments are the entries; `way` is how the last one writes its name. */
export function buildEml(entries: ArchiveEntry[], way: MailName = "plain"): Buffer {
  const attachments = entries.map(({ name, content }, i) =>
    part([...named(name, i === entries.length - 1 ? way : "plain"), "Content-Transfer-Encoding: base64"], base64(content))
  );
  return mail(multipart("mixed", [text("plain", "See the attached files."), ...attachments]));
}

/** A mail with a text, both plain and as HTML, and with what the further parts are. */
export function buildTextMail(content: string, html = "", more: string[] = []): Buffer {
  const both = multipart("alternative", [text("plain", content), text("html", `<html><body><p>${content}</p>${html}</body></html>`)]);
  return mail(more.length > 0 ? multipart("mixed", [both, ...more]) : both);
}

/** A part that is not in the mail: its header only says where it is. */
export const externalBody = (parameters: Record<string, string>): string =>
  part(
    [
      `Content-Type: message/external-body; ${Object.entries(parameters)
        .map(([key, value]) => `${key}=${quoted(value)}`)
        .join("; ")}`
    ],
    ["Content-Type: text/plain", "Content-ID: <external@example.com>", "", ""].join(CRLF)
  );
