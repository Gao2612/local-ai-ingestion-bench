# local-ai-ingestion-bench

**English** | [简体中文](README.zh-CN.md)

A **defensive, loopback-only canary benchmark suite** for testing local AI document/RAG ingestion pipelines, desktop chat importers, and knowledge-base parsers against common ingestion vulnerabilities:

- **Offline-to-Online SSRF (`CWE-918`)**: Detects whether an "offline" HTML/Markdown importer silently fetches external images, CSS, or iframes via a `127.0.0.1` loopback canary listener.
- **Active HTML/SVG Rendering XSS (`CWE-79`)**: Verifies stripping of `<script>`, `<iframe>`, `<foreignObject>`, inline event handlers, and `javascript:` links.
- **Invisible Unicode / Bidi Smuggling (`CWE-116`)**: Verifies whether RAG text chunkers strip zero-width and bidirectional Trojan Source control characters.
- **Archive Extraction Zip Slip (`CWE-22`)**: Provides POSIX and Windows traversal manifests to verify root-directory containment.

All probes are strictly **benign and loopback-only (`127.0.0.1`)** with zero runtime external dependencies.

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

## Companion Project
- [`mcp-desktop-guard`](https://github.com/Gao2612/mcp-desktop-guard) — Defensive static security auditor for Electron-based AI desktop clients, MCP servers, and AI agent supply chains.

## License
[MIT](LICENSE)
