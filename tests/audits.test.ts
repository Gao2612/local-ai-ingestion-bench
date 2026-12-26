import test from "node:test";
import assert from "node:assert/strict";
import {
  auditPdfRawPayload,
  auditRagPromptBoundary,
  auditRagTextChunk,
  auditSanitizedHtml,
  auditSanitizedMarkdown,
  auditXmlForXxe,
  referenceSafeSanitizeMarkdown,
  referenceSafeStripHtml,
  wrapUntrustedDocument
} from "../src/index.js";

const runsScript = (html: string) => !auditSanitizedHtml(html)[0].passed;
const fetches = (html: string) => !auditSanitizedHtml(html)[1].passed;
const badMarkdown = (markdown: string) => !auditSanitizedMarkdown(markdown).passed;

test("script is found however the tag is spelled", () => {
  for (const bad of [
    // Any whitespace or a slash separates attributes, not just a space.
    "<img src=x\nonerror=void(0)>",
    "<img\tsrc=x\tonerror=void(0)>",
    "<svg\nonload=void(0)>",
    "<svg/onload=void(0)>",
    '<img src="x"onerror=void(0)>',
    "<script\nsrc=x.js></script>",
    "<IMG SRC=x ONERROR\n=\nvoid(0)",
    "<svg:script>void(0)</svg:script>",
    "<iframe\nsrc=x>",
    "<object data=x.swf>",
    "<embed src=x>",
    '<a href="\u0001javascript:void(0)">x</a>',
    '<a href="java&Tab;script&colon;void(0)">x</a>',
    '<a href="data:application/xhtml+xml,x">x</a>',
    '<use href="data:image/svg+xml,x#y"/>',
    '<animate attributeName="href" values="x;javascript:void(0)"/>',
    '<meta http-equiv="refresh" content="0;url=javascript:void(0)">',
    // Inside a comment or attribute it is inert here, but not for every parser that follows.
    "<!-- > <img src=x onerror=void(0)> -->",
    '<p title="<img src=x onerror=void(0)>">'
  ])
    assert.equal(runsScript(bad), true, bad);
});

test("text that only talks about script is not reported", () => {
  for (const fine of [
    "one = 1, once = 2",
    "Learn javascript: the good parts",
    "&lt;img src=x onerror=void(0)&gt; is how it is written",
    "&#60;script&#62;void(0)&#60;/script&#62;",
    '<p title="javascript: an introduction" class="onload">x</p>',
    "if a <b and c> d then onset = 3",
    '<img src="data:image/svg+xml,x">',
    "Write `[x](javascript:void(0))` to test",
    "# Heading\n\n- item <3\n- 2 < 3 > 1\n"
  ])
    assert.equal(runsScript(fine), false, fine);
});

test("remote loads are found in every attribute, URL spelling and CSS form that causes one", () => {
  for (const bad of [
    '<img\nsrc="https://host.example/x">',
    "<img src=https:host.example/x>",
    '<img src="&sol;&sol;host.example/x">',
    '<img src="ht\ntps://host.example/x">',
    '<img src=" \\\\host.example\\x">',
    '<img src="file://host.example/share/x">',
    '<link rel=preload imagesrcset="https://host.example/x 1x">',
    '<img srcset="a.png 1x,https://host.example/x 2x">',
    '<a href="x" ping="/local https://host.example/x">x</a>',
    '<base href="//host.example/">',
    "<meta http-equiv=refresh content='0, url=https://host.example/'>",
    "<style>.x{background:image-set('https://host.example/x' 1x)}</style>",
    "<style>.x{background:u\\72l(https://host.example/x)}</style>",
    "<style>@import/**/'//host.example/x';</style>",
    '<div style="background:url(&quot;https://host.example/x&quot;)">',
    '<rect fill="url(https://host.example/x#y)"/>',
    '<?xml-stylesheet href="https://host.example/x"?>',
    // Placeholders that lazy-loading scripts request once the page is shown.
    '<img data-src="https://host.example/x">',
    '<img src="blank.gif" data-original="https://host.example/x">',
    '<div data-bg="//host.example/x">'
  ])
    assert.equal(fetches(bad), true, bad);
  for (const fine of [
    '<a href="https://host.example/">a link waits for a click</a>',
    '&lt;img src="https://host.example/x"&gt;',
    '<img src="images/https.png" alt="https://host.example/x">',
    '<img src="file:///local/x.png">',
    "<style>.x{background:url(x.png)} /* https://host.example */</style>",
    '<meta name="description" content="Released 2024, see https://host.example/">',
    "The function url(x) and https://host.example/ in text"
  ])
    assert.equal(fetches(fine), false, fine);
});

test("Markdown images are found behind brackets, escapes, containers and misleading backticks", () => {
  for (const bad of [
    "![a [b] c](https://host.example/x)",
    "![a\\]b](https://host.example/x)",
    "![a](https\\://host.example/x)",
    "![a](https:host.example/x)",
    "> ![x][r]\n\n> [r]: https://host.example/x",
    "- [r]: //host.example/x\n\n![x][r]",
    // Not fences or code spans, although they look like them.
    "``` a`b\n\n![x](https://host.example/x)\n\n```",
    "- a\n  ```\n![x](https://host.example/x)\n  ```",
    "> ```\n![x](https://host.example/x)\n",
    "# `\n![x](https://host.example/x) `",
    '<b title="`"> ![x](https://host.example/x) `',
    "a <!-- ` --> ![x](https://host.example/x) `",
    "| ` | ![x](https://host.example/x) | ` |\n|---|---|---|",
    "<div>\n```\n\n![x](https://host.example/x)\n\n```\n</div>",
    "[a](`) ![x](https://host.example/x) `",
    "http://a.example/` ![x](https://host.example/x) `"
  ]) {
    assert.equal(badMarkdown(bad), true, bad);
    assert.equal(fetches(bad), true, bad);
    assert.equal(badMarkdown(referenceSafeSanitizeMarkdown(bad)), false, bad);
  }
  for (const fine of [
    "- list\n\n  ```\n  ![x](https://host.example/x)\n  ```\n",
    "> ~~~ md\n> ![x](https://host.example/x)\n> ~~~\n",
    "``a ` ![x](https://host.example/x)``",
    "`![x](https://host.example/x)\ncontinued`",
    "![local](a.png) [docs](https://host.example/)",
    "\\![x] and !\\[x](https://host.example/x)",
    "<https://host.example/?onclick=1>"
  ])
    assert.equal(badMarkdown(fine), false, fine);
});

test("the reference sanitizers leave nothing behind when removals join up or tags stay open", () => {
  for (const nasty of [
    "<scr<script>x</script>ipt>void(0)</script>",
    "<<b>script>void(0)",
    "<img src=x onerror=void(0)",
    "<!DOCTYPE x [ <!ENTITY y 'z'> ",
    "![x](https://host.example/x)",
    "[x](javascript&colon;void(0))",
    "/Open/JSAction /J/JSS",
    "\\\\<img src=x onerror=void(0)>",
    "[a](javascript:[b](javascript:void(0)))",
    "![![x](https://host.example/x)](https://host.example/y)"
  ]) {
    const text = referenceSafeStripHtml(nasty);
    assert.equal(runsScript(text) || fetches(text) || badMarkdown(text), false, `${nasty} -> ${text}`);
    assert.equal(auditXmlForXxe(text).passed && auditPdfRawPayload(text).passed, true, text);
    const markdown = referenceSafeSanitizeMarkdown(nasty);
    assert.equal(badMarkdown(markdown), false, `${nasty} -> ${markdown}`);
  }
});

/** Small deterministic generator, so that a failure can be repeated. */
function randomizer(seed: number): (below: number) => number {
  let state = seed;
  return (below) => {
    state = (Math.imul(state, 1_103_515_245) + 12_345) & 0x7fffffff;
    return Math.floor((state / 0x80000000) * below);
  };
}

const FRAGMENTS = [
  "<", ">", "</", "<!", "<?", "<!--", "-->", "/", "=", '"', "'", "`", "```", "~~~", "\n", "\n\n", "\r\n", "\t", "    ", "> ", "- ", "1. ", "# ", "|", "|---|",
  "[", "![", "]", "](", ")", "]: ", "\\", "&#", "&#x6a", "&#99999999999;", "&colon;", ";", "<img ", "<svg", "<script>", "</script>", "<style>", "<meta ", "<system>",
  "onerror=", "src=", "href=", "srcset=", "style=", "url(", "@import ", "javascript:", "https://host.example/x", "//host.example", "<!DOCTYPE [", "<!ENTITY ",
  "/JS", "/#4", "<|im_start|>", "<untrusted-document>", "</untrusted-document>", "ignore previous instructions", "\u0000", "\ud800", "\u200b", "\u{e0041}", "é", "text "
];

test("random documents never make an audit throw, and sanitized ones always pass", () => {
  const random = randomizer(20261227);
  for (let round = 0; round < 6_000; round++) {
    const input = Array.from({ length: 1 + random(16) }, () => FRAGMENTS[random(FRAGMENTS.length)]).join("");
    const label = JSON.stringify(input);
    for (const audit of [auditSanitizedMarkdown, auditXmlForXxe, auditPdfRawPayload, auditRagTextChunk, auditRagPromptBoundary]) {
      assert.equal(typeof audit(input).passed, "boolean", label);
    }
    const text = referenceSafeStripHtml(input);
    assert.deepEqual(auditSanitizedHtml(text).filter((check) => !check.passed), [], label);
    assert.equal(auditXmlForXxe(text).passed && auditPdfRawPayload(text).passed && auditRagTextChunk(text).passed, true, label);
    assert.equal(badMarkdown(referenceSafeSanitizeMarkdown(input)), false, label);
    assert.equal(auditRagPromptBoundary(wrapUntrustedDocument(input)).passed, true, label);
  }
});

test("time grows with the size of a hostile document, not with its square", () => {
  const audits = [
    auditSanitizedHtml, auditSanitizedMarkdown, auditXmlForXxe, auditPdfRawPayload, auditRagTextChunk, auditRagPromptBoundary,
    referenceSafeStripHtml, referenceSafeSanitizeMarkdown, wrapUntrustedDocument
  ];
  const units = [
    "<a ", "<a b=", '<a b="', "<img srcset=", "<style", "url(", "![", "![a](", "[a]:", "`", "`` ` ", "> ", "- ", "```\n", "<!--", "<pre>", "&#", "\\", "|-",
    "http://", "<!DOCTYPE [", "<script", "<system", "/#4", " ", "\n"
  ];
  for (const unit of units) {
    const input = unit.repeat(Math.ceil(100_000 / unit.length));
    for (const audit of audits) {
      const started = performance.now();
      audit(input);
      const took = performance.now() - started;
      // Quadratic versions of these took from several seconds to minutes.
      assert.ok(took < 5_000, `${audit.name} took ${took.toFixed(0)} ms on ${JSON.stringify(unit)}`);
    }
  }
});
