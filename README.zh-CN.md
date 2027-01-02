# local-ai-ingestion-bench

[English](README.md) | **简体中文**

面向本地 AI 文档/RAG 导入器、桌面端聊天记录导入器与本地知识库解析器的**纯防御、仅回环（`127.0.0.1`）Canary 安全测试基准套件（`v0.25.0`）**，覆盖 11 大文档摄取安全检测维度：

- **离线变在线 SSRF（`ING-SSRF-001`，`CWE-918`）**：通过仅监听本机回环的 Canary HTTP 服务，验证标称“离线导入”的 HTML/Markdown 解析器是否偷偷发起外联图片/CSS/iframe、`srcset` 或 meta refresh 跳转请求，或在把 HTML 转成 Markdown 后仍保留远程图片，或仍保留 `data-src` 这类由懒加载脚本稍后才请求的占位属性。
- **IPv4/IPv6 嵌套云元数据 SSRF（`ING-SSRF-002`，`CWE-918`）**：校验对 IMDSv1/v2（`169.254.169.254`）、云元数据 IP 以及 IPv4-mapped（`::ffff:`，含方括号与十六进制）、SIIT、IPv4-compatible（`::a.b.c.d`）、NAT64（`64:ff9b::/96` 与 `64:ff9b:1::/48`）、6to4 等 IPv6 绕过向量的拦截能力。
- **URL 与重定向目标 SSRF 守卫（`ING-SSRF-003`，`CWE-918`）**：校验 URL 校验器是否拒绝非 HTTP(S) 协议（`file://`、`gopher://`）、内嵌凭据、回环地址、RFC 1918 内网、本地域名（`.local`/`.internal`）与特殊用途域名（`.onion`/`.invalid`/`.test`/`.example`/`.alt`）、单标签内网名（`instance-data`、`intranet`）以及 IPv6 内嵌私网 IPv4 目标，同时正常放行公网 HTTPS URL。
- **渲染层 XSS（`ING-XSS-001`，`CWE-79`）**：验证是否彻底清除 `<script>`、`<iframe>`、`<foreignObject>`、事件属性以及 `javascript:` / `vbscript:` / `data:text/html` 链接（含实体编码和空白符走私），HTML 页面和 SVG 文件都会测；把 HTML 转成 Markdown 的转换器也按同样的链接判断。
- **Markdown 远程图片外带与危险协议链接（`ING-MD-001`，`CWE-79`）**：验证 Markdown 净化器是否清除远程追踪像素图片（`![x](https://...)`、引用式远程图片定义、标签里带嵌套或转义括号、写在引用块里的定义、只是看起来像代码围栏的行后面的图片）、`javascript:` / `vbscript:` / `data:text/html` 链接，以及带事件属性或远程资源的原始 HTML；代码块与行内代码不计。
- **RAG 隐藏 Unicode 隐写（`ING-UNI-001`，`CWE-116`）**：验证文本切片器是否清洗零宽字符、BOM、软连字符、填充符、Unicode Tag 块、变体选择符（含能藏整段信息的补充区）与双向控制符（Trojan Source）。
- **PDF 活跃动作对象清理（`ING-PDF-001`，`CWE-94`）**：验证 PDF 解析流程是否清除 `/JavaScript`、`/JS`、`/OpenAction`、`/Launch`、`/AA`、`/SubmitForm`、`/ResetForm`、`/ImportData`、`/GoToR`、`/URI`、其余标准动作类型（`/Sound`、`/Movie`、`/Hide`、`/Named`、`/SetOCGState`、`/Rendition`、`/Trans`、`/GoTo3DView`）、`/XFA` 与 `/EmbeddedFile` 指令（内部导航 `/GoTo`、`/Thread` 不误报），包括 `/J#61vaScript` 这类 `#XX` 十六进制转义混淆。
- **XML/SVG/DOCX 外部实体 XXE 与 XInclude 拦截（`ING-XXE-001`，`CWE-611`）**：验证 XML/SVG/DOCX 解析流程是否剥离 `<!DOCTYPE>`、`<!ENTITY>` 、`XInclude`（带不带前缀都算）、schema import 与 `<?xml-stylesheet?>` 指令，防范 SSRF 与实体膨胀攻击。
- **RAG 间接提示注入边界隔离（`ING-PROMPT-001`，`CWE-74`）**：验证外部文档切片是否包裹在文档自己无法提前关闭的不可信数据边界内，防止 `<system>` 标签和注入指令直通模型。聊天模板符号（`<|im_start|>`、`<|eot_id|>`、`[INST]`、`<start_of_turn>` 等）即使在边界内也必须清除，因为分词器会把它们当成一轮对话的结束。边界叫什么名字都可以：基准先用一份无害文档学到结束标记，再送一份试图自己写出这个标记的文档。转义过的标签、随机标记、JSON 字符串都守得住；文档能照抄的固定标记，或 `Answer:` 这类提示词文字，守不住。边界还要按「模型完全听文档的话、让它照抄什么就照抄什么」来验：框内若还留着能直接触发的外泄通道——远程 Markdown 图片、`javascript:` 链接、渲染时会自动请求的原始 HTML——即使边界守得住也算失败，因为照抄进回答后只有代码能拦，边界拦不住。
- **压缩包路径穿越 Zip Slip（`ING-ZIP-001`，`CWE-22`）**：校验 POSIX 与 Windows 穿越用例集（`..`、盘符相对路径 `C:foo`、UNC/反斜杠路径）。
- **回环 Canary 零外联验证（`ING-CANARY-001`，`CWE-918`）**：确认解析过程中，以及最后一个钩子返回后的 2 秒内，对本机 `127.0.0.1` Canary 的外联数为 0。定时器、没等待的 fetch、后台进程晚发出的请求会被计入并单独指出；连上却没发出可读 HTTP 请求的连接也算。
- **真实文件导入（`ING-FILE-001`，`CWE-22` 与 `ING-FILE-002`，`CWE-611`）**：适配器提供 `importFile` 钩子时，在临时目录里交给它真实的 `.zip`、`.tar`、`.tar.gz`、`.tar.xz`、`.7z`、`.rar`、`.docx`、`.xlsx`、`.pptx`、`.epub`、`.odt`、`.ods`、`.odp`、`.eml`、`.msg`（Outlook）、`.pdf`、`.xml` 文件，再看实际结果：有没有把文件写到输出目录外（`../`、绝对路径、名字相近的兄弟目录、符号链接和硬链接，被导入器去掉空格后变成 `../` 的名字，以及用百分号编码、编码词、拆成两段或写在内容类型旁边的邮件附件名，Outlook 附件的短文件名或显示名，PDF 附件几处名字里只有一处有问题的，附带的邮件和带签名的邮件里也有，还有会被导入器拿来当文件名的邮件主题，编码过的和没编码的都有），有没有通过外部实体（包括 PDF 表单和元数据里的）、XInclude、外链图片、外链章节、指到书外面的电子书章节、只写了文件位置的邮件正文、Outlook 附件或 PDF 附件、符号链接把本机文件内容带回来，有没有去请求外链图片、模板或 DTD。
- **解压上限（`ING-FILE-003`，`CWE-409`）**：通过同一个钩子交给它一些会膨胀的小文件：ZIP、`.tar.gz`、`.tar.xz`、`.7z` 和 `.rar` 里放一个大文件、放许多加起来很大的文件，前两种还会放比压缩包自己声称的更多的内容（各 80 MiB，压缩后不到 200 KB），不写明文件有多大的 RAR，会成倍展开到 12 MiB 文本的 XML 和 Office 实体，以及 80 MiB 的 Word 文档、Excel 表、PPT 幻灯片、EPUB 电子书和 OpenDocument 文档，还有附件合计 80 MiB、或同一段文字在 1280 页上反复出现的 PDF。还有一些解压后几乎不变大、转成文本才变大的：同一张图、同一个单元格、同一页幻灯片或同一章反复使用，直到合计 80 MiB；以及一个 3 KB 的表格，两个单元格离得极远，把中间的空格子都用逗号补上就有这么大。会继续拆里层压缩包的导入器，还会收到单个很小、合起来很大的压缩包，有并排放的，也有一层套一层的，有同一种格式的，也有五种格式混着套的，还有挂在邮件附件里的。还有一个用来代替“自我包含”的压缩包：约 300 层互相套着，磁盘上不到 1 MB，光是各层压缩包本身加起来就有 80 MiB。它和真正自我包含的不同，是有尽头的；有些上限没把里层压缩包本身算进去，或只看每一层的压缩比，就拦不住它。会继续打开附带邮件的导入器，还会收到 80 封一封套一封的邮件，总共约 1 MB，把每一封都存成文件就有 80 MiB。拒收、截断或不拆里层都算通过。这些文件一次只跑一个，跑完马上删掉。
- **真实二进制 `.zip` / `.pdf` / `.docx`（OOXML）探针生成器（`--emit-corpus <dir>`）**：零外部依赖实时生成标准合法 PKZIP（含 `../canary-zipslip.txt`）、`%PDF-1.4`（含 `/OpenAction` + `/JavaScript`）以及 OOXML `.docx`（`word/document.xml` 内含 XXE + 零宽隐写 + 间接提示注入），可直接喂给任意真实解析器做端到端黑盒压测。
- **可插拔外部解析器适配器（`--adapter <module.mjs>` 与跨语言 `--adapter-cmd "<cli>"`）与 SARIF 2.1.0 输出（`--format sarif`）**：支持接入任意 Node/TS、Python、Go 或 Rust RAG/HTML/PDF 解析器并在 GitHub Code Scanning 中直接展示安全告警。

- **结果绑定 Corpus 哈希**：每次结果都记录产生它的 corpus 的 SHA-256（`corpusHash`，SARIF 输出中亦有）；`verifyBenchmarkPayload()` 重算比对，任一探针被改动后旧存档结果即不再通过校验，无哈希的旧结果永不通过。

全部探针均为**无害本地回环样例**，零运行时外部依赖。

---

## 零安装一键运行（`npx` 直连 GitHub）

```bash
# 直接运行内置参考基准并输出 Markdown 报告
npx github:Gao2612/local-ai-ingestion-bench --self-test --format markdown

# 导出 GitHub Code Scanning 标准 SARIF 2.1.0 报告
npx github:Gao2612/local-ai-ingestion-bench --self-test --format sarif --output ingestion-bench.sarif
```

想把命令留在电脑上，可以从 GitHub 全局安装。装过旧版的要先卸载，npm 没法直接覆盖：

```bash
npm uninstall -g local-ai-ingestion-bench
npm install -g github:Gao2612/local-ai-ingestion-bench
local-ai-ingestion-bench --self-test
```

## 接入自定义解析器评测（`--adapter`）

编写一个 ES Module（`my-adapter.mjs`），按需导出待测钩子（`stripHtml`、`sanitizeMarkdown`、`sanitizeRagChunk`、`sanitizePdfText`、`sanitizeXml`、`frameDocument`、`isPathEscapingRoot`、`isBlockedMetadataIp`、`isSafeIngestionUrl`、`importFile`）：

```js
// my-adapter.mjs
export default {
  name: "my-rag-importer",
  stripHtml: (html) => mySanitizer(html),
  isBlockedMetadataIp: (ip) => mySsrfGuard(ip)
};
```

适配器没有实现的钩子，对应检查会标为 `NOT TESTED`：不算通过、计入总分，并让命令返回非零退出码。因此上面的示例即使两个钩子都完美，最高也只有 36/100。内置参考实现只用于 `--self-test`。

每个文本钩子会先收到一份无害文档。如果返回里一点原文都没留下（例如永远返回空字符串），同样标为 `NOT TESTED`，因为这种“干净”说明不了什么。遇到恶意文档直接拒收是可以的。

对自定义 ESM 适配器或跨语言子进程命令（Python/Go/Rust 通过 JSON stdin → stdout 交互）执行评测：

```bash
# Node/TypeScript ESM 适配器
node dist/cli.js --adapter ./my-adapter.mjs --format sarif --output bench.sarif

# 跨语言子进程适配器（Python/Go/Rust 从 stdin 读取 {hook, input} JSON）
node dist/cli.js --adapter-cmd "python3 ./my_parser_adapter.py" --format sarif --output bench.sarif
```

[`examples/python_adapter.py`](examples/python_adapter.py) 是一份可以直接运行的完整适配器，写明了每个钩子收发的 JSON。没有实现的钩子请回答 `{"unsupported": true}`（会标为 `NOT TESTED`）；三个守卫类钩子必须返回 JSON 布尔值。请求是纯 ASCII，非 ASCII 字符写成 `\uXXXX`，所以不管控制台用什么编码，读到的内容都一样；回答请用 UTF-8 或同样的转义。Windows 上请用 `python` 代替 `python3`，`npx` 这类 `.cmd` 文件要通过 `cmd /c` 启动。

`importFile(filePath, outputDir)` 测的是导入器实际做了什么，而不是它说自己会怎么做。文档就返回文本，压缩包就解到 `outputDir`，要拒收就抛错。在内存里读压缩包的导入器可以直接返回文本，这样能测上限，但测不到文件会写到哪里。导入器自己在 `outputDir` 旁边写日志、锁文件或工作目录没有关系，只有文件真的落到恶意条目所指的位置才算越界。某种格式如果连无害文件都导入不了，会列为未测试。文件解压或转换后超过 64 MiB 就算没有上限；如果你的导入器有意允许更大，用 `--import-limit-mb`（最大 256）或适配器上的 `importLimitMb` 说明。它带来的三项检查只在有这个钩子时才计入，没有这个钩子的适配器分数不变。

钩子抛错、返回类型不对，或超过 15 秒没有回答（`--timeout-ms` 可调），只算它自己的检查失败，报告里写明原因，其余检查照常进行。退出码：0 全部通过；1 有检查失败或未测试；2 用法错误或适配器无法启动，此时不给分数。`--adapter` 模块与基准同进程运行，里面的同步死循环无法打断；可能出现这种情况的解析器请用 `--adapter-cmd`。

如果你的解析器会把工作交给更慢的环节（渲染队列、无头浏览器等），用 `--settle-ms 10000` 让 Canary 多听一会儿。窗口之后才发出的请求看不到。

## GitHub Action 快速接入

```yaml
- name: Run AI ingestion security benchmark
  uses: Gao2612/local-ai-ingestion-bench@v0.20.1
  with:
    adapter: "./security/my-adapter.mjs" # 省略则运行内置 --self-test
    format: "sarif"
    output: "ingestion-bench.sarif"
```

其他语言的解析器，把启动它的命令写进 `adapter-cmd`。路径里有空格时，给路径加上引号：

```yaml
- name: Run AI ingestion security benchmark
  uses: Gao2612/local-ai-ingestion-bench@v0.20.1
  with:
    adapter-cmd: "python3 ./security/my_adapter.py"
    format: "sarif"
    output: "ingestion-bench.sarif"
```

也可以在自己的步骤里直接运行命令行：

```bash
npx github:Gao2612/local-ai-ingestion-bench --adapter-cmd "python3 ./security/my_adapter.py" --format sarif --output ingestion-bench.sarif
```

---

## 拉取到本地与快速上手

```bash
git clone https://github.com/Gao2612/local-ai-ingestion-bench.git
cd local-ai-ingestion-bench
npm install
npm run build
npm test
npm run bench:demo
```

## 常用命令

```bash
# 运行内置参考管道自检（0-100 评分、A-F 等级、11 项全检）
node dist/cli.js --self-test

# 评测自定义解析器并导出 Markdown / SARIF 2.1.0 报告
node dist/cli.js --adapter ./my-adapter.mjs --format markdown --output report.md
node dist/cli.js --adapter ./my-adapter.mjs --format sarif --output bench.sarif

# 生成包含真实二进制 .zip（Zip Slip）与 .pdf（活跃动作）在内的完整黑盒测试语料包
node dist/cli.js --emit-corpus ./corpus-out --canary-url http://127.0.0.1:8787

# 独立启动本机回环 Canary 服务
node dist/cli.js --canary
```

## 配套项目
- [`mcp-desktop-guard`](https://github.com/Gao2612/mcp-desktop-guard) — 面向 Electron AI 桌面端、MCP Server 与 AI Agent 供应链的静态与供应链安全审计工具。

## 开源协议
[MIT](LICENSE)
