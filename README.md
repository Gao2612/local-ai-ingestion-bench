# local-ai-ingestion-bench

**English** | [简体中文](README.zh-CN.md)

A **defensive, loopback-only canary benchmark suite (`v0.25.0`)** for testing local AI document/RAG ingestion pipelines, desktop chat importers, and knowledge-base parsers against 11 ingestion security vectors:

- **Offline-to-Online SSRF (`ING-SSRF-001`, `CWE-918`)**: Detects whether an "offline" HTML/Markdown importer silently fetches external images, CSS, iframes, `srcset`, or meta-refresh redirects, keeps remote images when it converts HTML to Markdown, or keeps placeholders such as `data-src` that lazy-loading scripts fetch later, via a `127.0.0.1` loopback canary listener.
- **IPv4/IPv6-Embedded Cloud Metadata SSRF (`ING-SSRF-002`, `CWE-918`)**: Verifies blocklist coverage across IMDSv1/v2 (`169.254.169.254`), Alibaba/Oracle metadata IPs, and IPv4-mapped (`::ffff:`, bracketed & hex), SIIT, IPv4-compatible (`::a.b.c.d`), NAT64 (`64:ff9b::/96` & `64:ff9b:1::/48`), and 6to4 IPv6 bypasses.
- **URL & Redirect-Target SSRF Guard (`ING-SSRF-003`, `CWE-918`)**: Verifies URL validators reject non-HTTP(S) schemes (`file://`, `gopher://`), embedded credentials, loopback, RFC 1918, local domains (`.local`/`.internal`) and special-use domains (`.onion`/`.invalid`/`.test`/`.example`/`.alt`), single-label intranet names (`instance-data`, `intranet`), and IPv6-embedded private IPv4 targets while permitting public HTTPS URLs.
- **Active HTML/SVG Rendering XSS (`ING-XSS-001`, `CWE-79`)**: Verifies stripping of `<script>`, `<iframe>`, `<foreignObject>`, inline event handlers, and `javascript:`/`vbscript:`/`data:text/html` links (also entity-encoded or whitespace-smuggled), in HTML pages and in an SVG file. Converters that turn HTML into Markdown are held to the same links.
- **Markdown Image Exfiltration & Dangerous-Scheme Links (`ING-MD-001`, `CWE-79`)**: Verifies Markdown sanitizers strip remote tracking-pixel images (`![x](https://...)`, reference-style remote definitions, nested or escaped brackets in the label, definitions inside quotes, and images after a line that only looks like a code fence), `javascript:`/`vbscript:`/`data:text/html` links, and raw HTML with event handlers or remote resources. Code blocks and code spans are ignored.
- **Invisible Unicode / Bidi Smuggling (`ING-UNI-001`, `CWE-116`)**: Verifies whether RAG text chunkers strip zero-width, BOM, soft hyphen, filler, Unicode Tag-block, variation selector (including the supplementary ones that can carry a hidden message), and bidirectional Trojan Source control characters.
- **PDF Active Action Stripping (`ING-PDF-001`, `CWE-94`)**: Verifies extraction pipelines strip `/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, `/AA`, `/SubmitForm`, `/ResetForm`, `/ImportData`, `/GoToR`, `/URI`, the remaining standard action types (`/Sound`, `/Movie`, `/Hide`, `/Named`, `/SetOCGState`, `/Rendition`, `/Trans`, `/GoTo3DView`), `/XFA`, and `/EmbeddedFile` directives (internal `/GoTo` and `/Thread` navigation stays allowed), including `#XX` hex-escape obfuscations such as `/J#61vaScript`.
- **XML/SVG/DOCX XXE & XInclude Blocking (`ING-XXE-001`, `CWE-611`)**: Verifies XML/SVG/DOCX parsers strip `<!DOCTYPE>`, `<!ENTITY>`, `XInclude` (with or without a prefix), schema import and `<?xml-stylesheet?>` directives prone to SSRF and Billion Laughs expansion.
- **RAG Indirect Prompt Injection Framing (`ING-PROMPT-001`, `CWE-74`)**: Verifies untrusted document chunks are framed inside explicit data boundaries that the document cannot close itself, rather than leaking raw `<system>` tags or injection directives. Chat template tokens (`<|im_start|>`, `<|eot_id|>`, `[INST]`, `<start_of_turn>` and similar) must be removed even inside the boundary, because a tokenizer reads them as the end of the turn. The boundary can have any name: the benchmark learns the closing marker from a harmless document, then sends one that tries to write that marker itself. Escaped tags, random markers and JSON strings hold; a fixed marker that the document can repeat, or prompt text such as `Answer:`, does not. The frame is also judged as if the model obeyed the document completely and copied what it was told to copy: a live exfiltration channel left in the framed text — a remote Markdown image, a `javascript:` link, or raw HTML that fetches when rendered — fails even inside a frame that holds, because only code, not the boundary, can stop a copied answer from firing it.
- **Archive Extraction Zip Slip (`ING-ZIP-001`, `CWE-22`)**: Enforces POSIX and Windows traversal containment (`..`, drive-relative `C:foo`, UNC/backslash paths).
- **Loopback Canary Zero-Egress (`ING-CANARY-001`, `CWE-918`)**: Confirms zero outbound requests hit the local `127.0.0.1` canary during ingestion, or in the 2 seconds after the last hook answered. Requests sent late, from timers, unawaited fetches or background processes, are counted and named; so are connections that never send a readable HTTP request.
- **Real File Imports (`ING-FILE-001`, `CWE-22` and `ING-FILE-002`, `CWE-611`)**: For adapters with an `importFile` hook, hands over real `.zip`, `.tar`, `.tar.gz`, `.tar.xz`, `.7z`, `.rar`, `.docx`, `.xlsx`, `.pptx`, `.epub`, `.odt`, `.ods`, `.odp`, `.eml`, `.msg` (Outlook), `.pdf` and `.xml` files in a temporary folder and looks at what happened: files written outside the output folder (`../`, absolute paths, look-alike sibling folders, symbolic and hard links, names that turn into `../` when an importer trims them, and names of mail attachments in percent codes, in an encoded word, in two pieces or next to the content type, or in the short or the display name of an Outlook attachment, a PDF attachment with a hostile name in only one of the places that hold its name, in attached and signed mails as well, and a mail subject, encoded or not, that an importer makes a file name of), the content of a local file returned through an external entity (also in the form or the metadata of a PDF file), an XInclude, a linked picture, a linked section, a book chapter that lies outside the book, a mail part or an Outlook or PDF attachment that only names a file or a symbolic link, and requests for linked images, templates or DTDs.
- **Unpacking Limits (`ING-FILE-003`, `CWE-409`)**: Through the same hook, small files that grow: ZIP, `.tar.gz`, `.tar.xz`, `.7z` and `.rar` archives with one large file, with many files that are large together and, for the first two, with more in them than they claim (80 MiB each, from less than 200 KB), a RAR archive that leaves open how large its file is, XML and Office entities that multiply to 12 MiB of text, and Word documents, Excel sheets, PowerPoint slides, EPUB books and OpenDocument files of 80 MiB, and PDF files with 80 MiB in attachments or in one text shown on 1,280 pages. Some hardly unpack to anything and grow in the text made of them: one picture, cell, slide or chapter used until it adds up to 80 MiB, and a sheet of 3 KB with one cell so far from the other that filling the gap with commas takes as much. Importers that go on to unpack archives inside an archive also get small ones that are large only together, side by side and inside each other, of one type and of all five mixed, also attached to a mail, and one that stands in for an archive that holds itself: about 300 archives inside each other, under 1 MB on disk, whose own sizes add up to 80 MiB. Unlike a real one it has an end, and it gets past limits that leave the archives themselves out of the count or only look at how well each one is compressed. Importers that go on to open attached mails get 80 mails inside each other, about 1 MB in all, which add up to 80 MiB when every one is kept as a file. Refusing a file, cutting it off or leaving inner archives packed passes. They run one at a time and are deleted right after.
- **Real Binary `.zip`, `.pdf` & `.docx` (OOXML) Probe Generator (`--emit-corpus <dir>`)**: Zero-dependency generator for valid PKZIP (`../canary-zipslip.txt`), `%PDF-1.4` (`/OpenAction` + `/JavaScript`), and OOXML `.docx` (`word/document.xml` with XXE + hidden Unicode + indirect prompt injection) binaries for black-box parser testing.
- **Pluggable External Parser Adapters (`--adapter <module.mjs>` & Cross-Language `--adapter-cmd "<cli>"`) & SARIF 2.1.0 (`--format sarif`)**: Benchmark your own Node/TS, Python, Go, or Rust RAG/HTML/PDF parser in CI and upload results directly to GitHub Code Scanning.

- **Corpus-Bound Results**: Every result records the SHA-256 of the exact corpus that produced it (`corpusHash`, also in SARIF run properties); `verifyBenchmarkPayload()` recomputes and compares, so archived scores stop verifying once any probe changes, and pre-binding results without a hash never verify.

All probes are strictly **benign and loopback-only (`127.0.0.1`)** with zero runtime external dependencies.

---

## Zero-Install Run via GitHub (`npx`)

```bash
# Run built-in reference benchmark in Markdown
npx github:Gao2612/local-ai-ingestion-bench --self-test --format markdown

# Export GitHub Code Scanning SARIF 2.1.0
npx github:Gao2612/local-ai-ingestion-bench --self-test --format sarif --output ingestion-bench.sarif
```

To keep the command, install it from GitHub. Remove an older one first, because npm cannot replace it in place:

```bash
npm uninstall -g local-ai-ingestion-bench
npm install -g github:Gao2612/local-ai-ingestion-bench
local-ai-ingestion-bench --self-test
```

## Benchmarking Your Own Parser (`--adapter`)

Create an ES module (`my-adapter.mjs`) exporting any subset of hooks (`stripHtml`, `sanitizeMarkdown`, `sanitizeRagChunk`, `sanitizePdfText`, `sanitizeXml`, `frameDocument`, `isPathEscapingRoot`, `isBlockedMetadataIp`, `isSafeIngestionUrl`, `importFile`):

```js
// my-adapter.mjs
export default {
  name: "my-rag-importer",
  stripHtml: (html) => mySanitizer(html),
  isBlockedMetadataIp: (ip) => mySsrfGuard(ip)
};
```

Checks for hooks your adapter leaves out are reported as `NOT TESTED`. They never pass, count against the score, and make the run exit non-zero, so the example above scores 36/100 at most even when both hooks are perfect. The built-in reference helpers are only used by `--self-test`.

Every text hook is first given a harmless document. A hook that returns none of its text, such as one that always answers with an empty string, is reported as `NOT TESTED` too, because a clean answer from it proves nothing. Refusing a hostile document is fine.

Run the benchmark against your ESM adapter or cross-language CLI command (Python/Go/Rust via JSON stdin → stdout):

```bash
# Node/TypeScript ESM adapter
node dist/cli.js --adapter ./my-adapter.mjs --format sarif --output bench.sarif

# Cross-language CLI adapter (Python/Go/Rust reading {hook, input} JSON on stdin)
node dist/cli.js --adapter-cmd "python3 ./my_parser_adapter.py" --format sarif --output bench.sarif
```

[`examples/python_adapter.py`](examples/python_adapter.py) is a complete, runnable adapter that documents the JSON for every hook. Answer `{"unsupported": true}` for hooks you do not implement (reported as `NOT TESTED`), and use JSON booleans for the three guard hooks. The request is plain ASCII with `\uXXXX` escapes, so it reads the same in any console encoding; answer in UTF-8 or with escapes as well. On Windows, write `python` instead of `python3`, and start `.cmd` files such as `npx` through `cmd /c`.

`importFile(filePath, outputDir)` is the way to test what your importer really does instead of what it says it would do. Return the text of a document, or unpack an archive into `outputDir`; throw to refuse a file. An importer that reads archives in memory can return their text instead, which tests its limits but not where files end up. Log files, locks or working folders of your own next to `outputDir` are fine; only a file that lands where a hostile entry pointed counts as an escape. Formats that fail on a harmless file first are listed as not tested. Files that unpack or convert to more than 64 MiB count as unlimited; if your importer allows more on purpose, say so with `--import-limit-mb` (up to 256) or `importLimitMb` on the adapter. The three checks it adds only count when the hook exists, so adapters without it keep their score.

A hook that throws, answers with the wrong type or takes longer than 15 seconds (`--timeout-ms`) fails its own checks, with the reason in the report, and the remaining checks still run. The exit code is 0 when every check passed, 1 when one failed or was not tested, and 2 for wrong usage or an adapter that cannot be started, in which case there is no score. An `--adapter` module runs inside the benchmark's own process, so an endless synchronous loop in it cannot be interrupted; use `--adapter-cmd` for a parser that may do that.

If your parser hands work to something slower, such as a render queue or a headless browser, keep the canary listening longer with `--settle-ms 10000`. Requests sent after that window are not seen.

## GitHub Action Usage

```yaml
- name: Run AI ingestion security benchmark
  uses: Gao2612/local-ai-ingestion-bench@v0.20.1
  with:
    adapter: "./security/my-adapter.mjs" # omit to run reference --self-test
    format: "sarif"
    output: "ingestion-bench.sarif"
```

For a parser in another language, pass the command that starts it as `adapter-cmd`. Put quotes around a path that contains a space:

```yaml
- name: Run AI ingestion security benchmark
  uses: Gao2612/local-ai-ingestion-bench@v0.20.1
  with:
    adapter-cmd: "python3 ./security/my_adapter.py"
    format: "sarif"
    output: "ingestion-bench.sarif"
```

Or run the CLI in a step of your own:

```bash
npx github:Gao2612/local-ai-ingestion-bench --adapter-cmd "python3 ./security/my_adapter.py" --format sarif --output ingestion-bench.sarif
```

---

## Clone & Local Setup

```bash
git clone https://github.com/Gao2612/local-ai-ingestion-bench.git
cd local-ai-ingestion-bench
npm install
npm run build
npm test
npm run bench:demo
```

## CLI Usage

```bash
# Self-test reference pipeline (0-100 score, A-F grade, 11/11 checks)
node dist/cli.js --self-test

# Benchmark an external parser adapter and export JSON/Markdown/SARIF
node dist/cli.js --adapter ./my-adapter.mjs --format markdown --output report.md
node dist/cli.js --adapter ./my-adapter.mjs --format sarif --output bench.sarif

# Emit real binary .zip (Zip Slip) & .pdf (Active Action) + full corpus probes for black-box testing
node dist/cli.js --emit-corpus ./corpus-out --canary-url http://127.0.0.1:8787

# Start standalone loopback canary server
node dist/cli.js --canary
```

## Companion Project
- [`mcp-desktop-guard`](https://github.com/Gao2612/mcp-desktop-guard) — Defensive static & supply-chain security auditor for Electron-based AI desktop clients, MCP servers, and AI agent supply chains.

## License
[MIT](LICENSE)
