# local-ai-ingestion-bench

[English](README.md) | **简体中文**

面向本地 AI 文档/RAG 导入器、桌面端聊天记录导入器与本地知识库解析器的**纯防御、仅回环（`127.0.0.1`）Canary 安全测试基准套件**：

- **离线变在线 SSRF（`CWE-918`）**：通过仅监听本机回环的 Canary HTTP 服务，验证标称“离线导入”的 HTML/Markdown 解析器是否偷偷发起外联图片/CSS/iframe 请求或 meta refresh 跳转。
- **渲染层 XSS（`CWE-79`）**：验证是否彻底清除 `<script>`、`<iframe>`、`<foreignObject>`、事件属性与 `javascript:` 链接。
- **RAG 隐藏 Unicode 隐写（`CWE-116`）**：验证文本切片器是否清洗零宽字符与双向控制符（Trojan Source）。
- **PDF 活跃动作对象清理（`CWE-94`）**：验证 PDF 解析流程是否清除 `/JavaScript`、`/JS`、`/OpenAction`、`/Launch` 与 `/AA` 指令。
- **压缩包路径穿越 Zip Slip（`CWE-22`）**：提供 POSIX 与 Windows 穿越用例集，校验解压根目录边界。
- **CI JSON 输出与 GitHub Action（`action.yml`）**：支持 `--format json --output bench.json` 及 `uses: Gao2612/local-ai-ingestion-bench@v0.2.0` 一键接入。

全部探针均为**无害本地回环样例**，零运行时外部依赖。

---

## 零安装一键运行（`npx` 直连 GitHub）

```bash
npx github:Gao2612/local-ai-ingestion-bench --self-test --format markdown
```

## 拉取到本地与快速上手

```bash
git clone https://github.com/Gao2612/local-ai-ingestion-bench.git
cd local-ai-ingestion-bench
npm install
npm run build
npm test
npm run bench:demo
```

## 用法

```bash
# 自检：每个 corpus 探针必须原始状态被标记、参考清洗后干净；
# Canary 检查带阳性对照（会抓取引用资源的朴素导入器必须触发回环 Canary）。
node dist/cli.js --self-test

# 启动回环 Canary，把你的导入器指向探针 URL。
node dist/cli.js --canary

# 审计你的导入器/渲染器对某个 corpus 探针的输出。
node dist/cli.js --audit path/to/importer-output.html
```

## 配套项目
- [`mcp-desktop-guard`](https://github.com/Gao2612/mcp-desktop-guard) — 面向 Electron AI 桌面端、MCP Server 与 AI Agent 供应链的静态安全审计工具。

## 开源协议
[MIT](LICENSE)
