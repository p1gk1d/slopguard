# SlopGuard

**在执行安装之前，验真 AI Agent 写进你项目里的每一个依赖包。**

[English](README.md) | 简体中文

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![CI](https://github.com/p1gk1d/slopguard/actions/workflows/ci.yml/badge.svg)](https://github.com/p1gk1d/slopguard/actions/workflows/ci.yml)

**SlopGuard** 是一款轻量级、零侵入、零核心第三方依赖的开源 CLI 安全效率工具，专精于检测 AI 编程智能体（Codex、Claude Code、Cursor 等）产出代码中的**包名幻觉（Package Hallucination）**与**幻觉抢注投毒风险（Slopsquatting）**。

## 为什么需要 SlopGuard？

当 AI Agent 帮你写代码、改 `requirements.txt` 或 `pyproject.toml` 时，常见两类隐患：
1. **纯幻觉包（404）**：AI 编造了不存在的第三方库名，导致安装报错、浪费排查时间。
2. **幻觉抢注投毒（Slopsquatting）**：攻击者提前在 PyPI / npm 抢注大模型高频编造的假包名并植入恶意代码。此时包虽然返回 200 存在，但一旦 `pip install` 就会中招。

SlopGuard 直接查询官方公开元数据接口（**无需任何 API Key**），提供**两层确定性验真**：
- **存在性验真**：快速揪出不存在的幻觉包，并基于名称相似度给出“你是不是想用某个热门真包”的纠错建议。
- **Slopsquatting 风险预警**：综合评估包的注册时间、历史版本数、是否关联开源代码仓库、是否与热门包名高度相似（Typosquatting），在安装前提前预警。

## 快速开始

### 安装（源码模式）
```bash
git clone https://github.com/p1gk1d/slopguard.git
cd slopguard
pip install -e .
```

### 傻瓜式快速上手
```bash
# 零参数直接扫描当前项目目录
slopguard

# 安全装包替身：装包前自动验真，发现幻觉/高危包立刻拦截
slopguard pip install requests fastapi

# 扫描指定文件或输出 JSON（便于接入 CI/CD）
slopguard check requirements.txt
slopguard check . --format json

# 一键生成 AI Agent PreToolUse Hook 配置（可选同时安装 Git pre-commit）
slopguard init --git-hook

# 直接测试 Agent Hook 事前拦截效果（拦截时会触发桌面通知并返回退出码 2）
slopguard hook --command "pip install reqeusts"
```

## 项目架构

SlopGuard 采用清晰的管道式插件架构，方便持续扩展新语言生态与验真器：

```text
目标文件 --> Extractors (依赖提取器) --> Verifiers (官方源验真与风险评分) --> Reporters (终端/JSON 报告)
```

- `src/slopguard/extractors/`：从依赖清单与源码 AST 中提取外部包名。
- `src/slopguard/verifiers/`：校验官方源存在性并计算 Slopsquatting 风险等级。
- `src/slopguard/engine.py`：并发扫描编排引擎。
- `src/slopguard/reporter.py`：终端可读报告与结构化 JSON 输出。

## 迭代路线图（Roadmap）

- [x] 核心 CLI 与插件化管道架构（核心运行零第三方依赖）
- [x] Python 依赖提取器（支持 `requirements.txt`、`pyproject.toml`、`import` AST）
- [x] PyPI 存在性校验 + Slopsquatting 风险启发式评分 + 热门包纠错建议
- [ ] `--diff` 模式：仅扫描 `git diff` 新增改动，秒级响应
- [ ] 本地缓存机制，避免重复查询官方源
- [ ] Node.js (`package.json` + npm Registry) 支持
- [ ] Rust (`Cargo.toml`) 与 Go (`go.mod`) 生态支持
- [ ] Markdown / BibTeX 文档 URL 存活与学术论文 DOI/arXiv 验真
- [ ] Git Pre-commit Hook、GitHub Action 与轻量级 MCP Server 集成

## 参与贡献

非常欢迎提交 Issue 与 Pull Request！请参阅 [CONTRIBUTING.md](CONTRIBUTING.md) 了解如何添加新的语言提取器、验真器或风险规则。

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
