# local-ai-ingestion-bench

**English** | [简体中文](README.zh-CN.md)

A **defensive, loopback-only canary benchmark suite** for testing local AI document/RAG ingestion pipelines, desktop chat importers, and knowledge-base parsers against common ingestion vulnerabilities:

- **Offline-to-Online SSRF (`CWE-918`)**: Detects whether an "offline" HTML/Markdown importer silently fetches external images, CSS, iframes, or meta-refresh redirects via a `127.0.0.1` loopback canary listener.
- **Active HTML/SVG Rendering XSS (`CWE-79`)**: Verifies stripping of `<script>`, `<iframe>`, `<foreignObject>`, inline event handlers, and `javascript:` links.
- **Invisible Unicode / Bidi Smuggling (`CWE-116`)**: Verifies whether RAG text chunkers strip zero-width and bidirectional Trojan Source control characters.
- **PDF Active Action Stripping (`CWE-94`)**: Verifies extraction pipelines strip `/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, and `/AA` directives.
- **Archive Extraction Zip Slip (`CWE-22`)**: Provides POSIX and Windows traversal manifests to verify root-directory containment.
- **CI-Ready JSON Output & GitHub Action (`action.yml`)**: Supports `--format json --output bench.json` and 5-line GitHub Actions integration (`uses: Gao2612/local-ai-ingestion-bench@v0.2.0`).

All probes are strictly **benign and loopback-only (`127.0.0.1`)** with zero runtime external dependencies.

---

## Zero-Install Run via GitHub (`npx`)

```bash
npx github:Gao2612/local-ai-ingestion-bench --self-test --format markdown
```

## Clone & Local Setup

```bash
git clone https://github.com/Gao2612/local-ai-ingestion-bench.git
cd local-ai-ingestion-bench
npm install
npm run build
npm test
npm run bench:demo
```

## Usage

```bash
# Self-test: every corpus probe must be flagged raw and clean after reference
# stripping; the canary check includes a positive control (a naive importer
# that fetches referenced resources must trip the loopback canary).
node dist/cli.js --self-test

# Start the loopback canary and point your importer at the probe URLs.
node dist/cli.js --canary

# Audit output produced by your importer/renderer for a corpus probe.
node dist/cli.js --audit path/to/importer-output.html
```

## Companion Project
- [`mcp-desktop-guard`](https://github.com/Gao2612/mcp-desktop-guard) — Defensive static security auditor for Electron-based AI desktop clients, MCP servers, and AI agent supply chains.

## License
[MIT](LICENSE)
