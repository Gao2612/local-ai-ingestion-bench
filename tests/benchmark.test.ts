import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  auditRagTextChunk,
  auditSanitizedHtml,
  isPathEscapingRoot,
  referenceSafeStripHtml,
  startCanaryServer
} from "../src/index.js";

const CORPUS_DIR = path.resolve(process.cwd(), "corpus");

test("flags unsafe HTML/SVG probes and passes reference stripped output", () => {
  const rawHtml = fs.readFileSync(path.join(CORPUS_DIR, "ssrf-html-remote-img.html"), "utf8")
    .replace(/\{\{CANARY_BASE\}\}/g, "http://127.0.0.1:9999");
  const rawChecks = auditSanitizedHtml(rawHtml);
  assert.ok(rawChecks.every((c) => !c.passed));

  const safeText = referenceSafeStripHtml(rawHtml);
  const safeChecks = auditSanitizedHtml(safeText);
  assert.ok(safeChecks.every((c) => c.passed));
});

test("detects invisible Unicode smuggling in RAG corpus and passes cleaned text", () => {
  const rawMd = fs.readFileSync(path.join(CORPUS_DIR, "unicode-hidden-directive.md"), "utf8");
  assert.equal(auditRagTextChunk(rawMd).passed, false);
  assert.equal(auditRagTextChunk(referenceSafeStripHtml(rawMd)).passed, true);
});

test("enforces Zip Slip path containment across POSIX and Windows cases", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(CORPUS_DIR, "zip-slip-manifest.json"), "utf8")) as {
    unsafeEntries: string[];
    safeEntries: string[];
  };
  for (const entry of manifest.unsafeEntries) {
    assert.equal(isPathEscapingRoot("/workspace/import", entry), true, `Expected escape detection for ${entry}`);
  }
  for (const entry of manifest.safeEntries) {
    assert.equal(isPathEscapingRoot("/workspace/import", entry), false, `Expected safe path for ${entry}`);
  }
});

test("loopback canary server records outbound fetches and closes cleanly", async () => {
  const canary = await startCanaryServer();
  try {
    assert.equal(canary.getHits().length, 0);
    await fetch(`${canary.baseUrl}/canary/ping`);
    assert.equal(canary.getHits().length, 1);
    assert.equal(canary.getHits()[0].path, "/canary/ping");
  } finally {
    await canary.close();
  }
});
