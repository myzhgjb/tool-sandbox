# tool-sandbox — Agent 工具调用的参数校验与安全沙箱

## 1. 项目介绍

当 LLM Agent 要调用外部工具（读文件、查数据库、执行 shell）时，最大的风险不是模型笨，而是**参数失控**：类型错误、越界、路径穿越、命令注入。tool-sandbox 是一个聚焦"调用前门禁"的独立实现：用声明式 schema 校验每个参数，用可配置策略拦截危险输入，把每次调用写进只追加的审计链。它是纯 Python 标准库实现，零第三方依赖，Windows/PATH 上的 python 3.13 直接可跑。

**参考项目**：[huggingface/smolagents](https://github.com/huggingface/smolagents) —— Hugging Face 的轻量代码型 Agent 框架，其 CodeAgent 让模型以 Python 代码调用工具，并明确强调 `LocalPythonExecutor` 不是安全沙箱、应配合 E2B/Docker 等真正隔离。本项目的灵感来自它提出的"工具调用必须放在安全边界内"这一理念，但完全重写为一个零依赖、聚焦参数校验与审计门禁的最小实现，不复用其任何代码。

## 2. 核心架构

```
Agent 请求 (tool_name + args)
        │
        ▼
┌──────────────────────────────────────────┐
│ SandboxExecutor.execute()                │
│  1. 工具存在性检查                         │
│  2. SecurityPolicy.decide_tool() 策略裁决  │  ← 白名单 / 风险等级门禁
│  3. ParameterSpec.check() 逐参数校验       │  ← 类型/必填/范围/枚举/长度
│  4. SecurityPolicy.scan_values() 危险扫描  │  ← 路径穿越/shell 注入/敏感路径
│  5. ToolSpec.handler() 受控执行            │  ← 异常转为结果, 不冒泡
│  6. AuditLog.add() 写审计链               │  ← 参数只存哈希, 不存明文
└──────────────────────────────────────────┘
        │
        ▼
  SandboxOutcome (decision / ok / result / errors)
```

关键设计取舍：
- **危险参数只存哈希**：审计记录用 SHA-256 前 16 位存参数摘要，避免把密码等敏感值写进日志。
- **异常不外泄**：handler 抛异常时转成 `SandboxOutcome(error=...)`，保证 Agent 循环不会因单个工具崩溃。
- **三态裁决**：ALLOW / DENY / REVIEW，参数校验失败归 REVIEW（可人工复核），策略拒绝归 DENY，语义清晰。

## 3. 目录结构

```
tool-sandbox/
├── src/
│   ├── __init__.py
│   └── tool_sandbox.py     # 全部核心实现 (~330 行)
├── tests/
│   ├── __init__.py
│   ├── test_tool_sandbox.py # 27 项 unittest 断言
│   └── make_screenshots.py  # 截图生成脚本
├── screenshots/
│   ├── 01-demo-output.png   # 真实 demo 运行输出
│   └── 02-test-result.png   # 真实 unittest 结果
├── README.md
└── .gitignore
```

## 4. 运行过程（真实实测输出）

测试：
```bash
$ python -m unittest discover -s tests
...........................................  (27 dots)
Ran 27 tests in 0.002s
OK
```

Demo：
```bash
$ python src/tool_sandbox.py
==============================================================
tool-sandbox 演示: 工具调用的参数校验与安全沙箱
==============================================================
注册工具: read_file, run_command, web_search (共 3 个)

--- 合法搜索 ---
[OK] web_search -> allow: 执行成功
      返回: 搜索 'agent 沙箱' 的前 3 条结果

--- 参数越界 ---
[BLOCK] web_search -> review: 参数校验失败
      · limit: 999 超过上限 20

--- 路径穿越攻击 ---
[BLOCK] read_file -> deny: 危险参数被拦截: path: 命中危险特征 ..\/|..\\ ...

--- 高风险工具 ---
[BLOCK] run_command -> deny: 工具 run_command 风险等级 high 被门禁拒绝

--- 审计链摘要 ---
记录数: 6, 裁决分布: {'allow': 1, 'review': 1, 'deny': 4}
```

## 5. 截图说明

- `screenshots/01-demo-output.png`：6 组调用场景的运行输出，绿色为放行、红色为拦截，底部是审计链摘要。
- `screenshots/02-test-result.png`：`python -m unittest discover -s tests` 的真实终端结果。

两张截图均由 `tests/make_screenshots.py` 用微软雅黑字体渲染生成。

## 6. 与参考项目的差距 + 许可

smolagents 是完整的 Agent 框架，支持代码即动作、多模型接入、Hub 工具共享和真实云沙箱（E2B/Modal/Docker）。本项目刻意做了减法：
- **不含 LLM 调用层**：只做调用前门禁，假设上层已经产出 tool_name + args。
- **不做进程级隔离**：危险扫描是模式匹配（best-effort），不是真正的安全边界；生产环境仍需配合 OS 级沙箱。
- **单一风险模型**：风险等级是静态声明，没有 smolagents 的细粒度 executor 策略。

适合用作 Agent 工具调用的教学样例或轻量门禁模块，不适合直接作为面对不可信输入的安全边界。

**许可证**：MIT License.
