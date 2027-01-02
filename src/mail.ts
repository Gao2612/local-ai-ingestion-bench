/** Writes mails as .eml files: a text, attachments whose names are written in one of several ways, attached and signed mails. */
import crypto from "node:crypto";
import type { ArchiveEntry } from "./archives.js";

const CRLF = "\r\n";
const BOUNDARY = "=_ingestion-bench";

const quoted = (value: string) => `"${value.replace(/["\\]/g, "\\$&")}"`;
const base64 = (content: Buffer) => content.toString("base64").replace(/.{76}(?=.)/g, `$&${CRLF}`);
const part = (headers: string[], body: string) => [...headers, "", body].join(CRLF);
function multipart(kind: string, parts: string[], parameters = ""): string {
  // Mails inside each other need a boundary of their own each, so it depends on what it goes around.
  const hash = crypto.createHash("sha256");
  for (const one of parts) hash.update(one, "latin1");
  const boundary = `${BOUNDARY}-${hash.digest("hex").slice(0, 16)}`;
  return part(
    [`Content-Type: multipart/${kind}; ${parameters}boundary=${quoted(boundary)}`],
    [...parts.map((one) => `--${boundary}${CRLF}${one}`), `--${boundary}--`, ""].join(CRLF)
  );
}
const mail = (content: string, subject = "Report") =>
  Buffer.from(
    [
      "From: sender@example.com",
      "To: reader@example.com",
      `Subject: ${subject}`,
      "Date: Thu, 01 Jan 2026 00:00:00 +0000",
      "Message-ID: <report@example.com>",
      "MIME-Version: 1.0",
      content
    ].join(CRLF),
    "latin1"
  );

/** The ways to write the name of an attachment. Python's own parser, for one, reads all of them. */
export type MailName = "plain" | "percent" | "word" | "pieces" | "type";
const named = (name: string, way: MailName): string[] => {
  const type = "Content-Type: application/octet-stream";
  if (way === "type") return [`${type}; name=${quoted(name)}`];
  const value = {
    plain: () => `filename=${quoted(name)}`,
    percent: () => `filename*=utf-8''${encodeURIComponent(name)}`,
    // Cut inside the dots, so that neither piece has a `..` of its own.
    pieces: () => `filename*0*=utf-8''${encodeURIComponent(name.slice(0, 1))};${CRLF} filename*1*=${encodeURIComponent(name.slice(1))}`,
    word: () => `filename="=?utf-8?B?${Buffer.from(name, "utf8").toString("base64")}?="`
  }[way]();
  return [type, `Content-Disposition: attachment; ${value}`];
};

/** A subject in two encoded words, one of each kind, which belong together without the space between them. Cut like a name in pieces. */
const encodedWords = (subject: string): string => {
  const quotedPrintable = [...Buffer.from(subject.slice(1), "utf8")].map((byte) => (/[a-z0-9]/i.test(String.fromCharCode(byte)) ? String.fromCharCode(byte) : `=${byte.toString(16).toUpperCase().padStart(2, "0")}`));
  return `=?utf-8?B?${Buffer.from(subject.slice(0, 1), "utf8").toString("base64")}?=${CRLF} =?utf-8?Q?${quotedPrintable.join("")}?=`;
};

const text = (kind: string, content: string) => part([`Content-Type: text/${kind}; charset=utf-8`, "Content-Transfer-Encoding: base64"], base64(Buffer.from(content, "utf8")));

/** One node of the DER code that signatures are written in. */
function der(tag: number, ...content: Buffer[]): Buffer {
  const body = Buffer.concat(content);
  const size = Buffer.alloc(4);
  size.writeUInt32BE(body.length);
  const length = body.length < 0x80 ? Buffer.from([body.length]) : Buffer.from([0x84, ...size]);
  return Buffer.concat([Buffer.from([tag]), length, body]);
}
const oid = (hex: string) => der(0x06, Buffer.from(hex, "hex"));
const pkcs7 = (type: number) => oid(`2a864886f70d0107${type.toString(16).padStart(2, "0")}`);
const sequence = (...content: Buffer[]) => der(0x30, ...content);
const set = (...content: Buffer[]) => der(0x31, ...content);
const integer = (value: number) => der(0x02, Buffer.from([value]));
const SHA256 = sequence(oid("608648016503040201"));
const ECDSA_SHA256 = sequence(oid("2a8648ce3d040302"));

/** A certificate that its own owner has signed, made for this run. Anyone can write such a one. */
function selfSigned(): { key: crypto.KeyObject; certificate: Buffer; id: Buffer } {
  const { publicKey, privateKey: key } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const name = sequence(set(sequence(oid("550403"), der(0x0c, Buffer.from("Benign Benchmark Sender", "utf8")))));
  const time = (value: string) => der(0x17, Buffer.from(value, "latin1"));
  const serial = integer(1);
  const facts = sequence(serial, ECDSA_SHA256, name, sequence(time("250101000000Z"), time("491231235959Z")), name, publicKey.export({ type: "spki", format: "der" }));
  const certificate = sequence(facts, ECDSA_SHA256, der(0x03, Buffer.from([0]), crypto.sign("sha256", facts, key)));
  return { key, certificate, id: sequence(name, serial) };
}

/** A signature (CMS SignedData) for the content, which it may hold as well. */
function signature(content: Buffer, holdsIt: boolean): Buffer {
  const { key, certificate, id } = selfSigned();
  const held = holdsIt ? [der(0xa0, der(0x04, content))] : [];
  const signer = sequence(integer(1), id, SHA256, ECDSA_SHA256, der(0x04, crypto.sign("sha256", content, key)));
  return sequence(pkcs7(2), der(0xa0, sequence(integer(1), set(SHA256), sequence(pkcs7(1), ...held), der(0xa0, certificate), set(signer))));
}
const pkcs7Part = (type: string, name: string, content: Buffer) =>
  part([`Content-Type: application/${type}; name="${name}"`, `Content-Disposition: attachment; filename="${name}"`, "Content-Transfer-Encoding: base64"], base64(content));

export interface MailOptions {
  /** How the last of the entries writes its name. */
  way?: MailName;
  subject?: string;
  /** Write the subject in encoded words. */
  encodeSubject?: boolean;
  /** Mails to attach as they are, with or without a name of their own. */
  mails?: Array<{ content: Buffer; name?: string }>;
  /** With the signature next to what it is for, or around it. It fits, but nobody has vouched for who signed. */
  signed?: "next to" | "around";
}

/** A mail whose attachments are the entries. */
export function buildEml(entries: ArchiveEntry[], { way = "plain", subject: plainSubject, encodeSubject, mails = [], signed }: MailOptions = {}): Buffer {
  const subject = encodeSubject && plainSubject ? encodedWords(plainSubject) : plainSubject;
  const attachments = entries.map(({ name, content }, i) =>
    part([...named(name, i === entries.length - 1 ? way : "plain"), "Content-Transfer-Encoding: base64"], base64(content))
  );
  const attachedMails = mails.map(({ content, name }) =>
    part(["Content-Type: message/rfc822", ...(name === undefined ? [] : [`Content-Disposition: attachment; filename=${quoted(name)}`])], content.toString("latin1"))
  );
  const all = multipart("mixed", [text("plain", "See the attached files."), ...attachments, ...attachedMails]);
  if (signed === "around") return mail(pkcs7Part("pkcs7-mime; smime-type=signed-data", "smime.p7m", signature(Buffer.from(all, "latin1"), true)), subject);
  if (signed === "next to") {
    return mail(multipart("signed", [all, pkcs7Part("pkcs7-signature", "smime.p7s", signature(Buffer.from(all, "latin1"), false))], 'protocol="application/pkcs7-signature"; micalg=sha-256; '), subject);
  }
  return mail(all, subject);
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
