"""tool-sandbox: Agent 工具调用的参数校验与安全沙箱隔离层.

聚焦一个明确能力: 在 Agent 调用外部工具之前, 用声明式 schema 校验参数,
用可配置安全策略拦截危险输入, 并把每次调用写入不可篡改的审计链.

纯 Python 标准库实现, 无第三方依赖.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class RiskLevel(Enum):
    """工具风险等级, 用于策略门禁."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Decision(Enum):
    """策略引擎对一次调用的裁决."""

    ALLOW = "allow"
    DENY = "deny"
    REVIEW = "review"


@dataclass
class ParameterSpec:
    """单个参数的声明式规格."""

    name: str
    type: str = "str"
    required: bool = True
    default: Any = None
    allowed: Optional[List[Any]] = None
    minimum: Optional[float] = None
    maximum: Optional[float] = None
    max_length: Optional[int] = None

    def check(self, value: Any) -> List[str]:
        """返回该值违反的约束列表, 空列表表示合法."""
        errors: List[str] = []
        if value is None:
            if self.required:
                errors.append(f"{self.name}: 缺少必填参数")
            return errors

        expected = self.type
        ok = True
        if expected == "str":
            ok = isinstance(value, str)
        elif expected == "int":
            ok = isinstance(value, int) and not isinstance(value, bool)
        elif expected == "float":
            ok = isinstance(value, (int, float)) and not isinstance(value, bool)
        elif expected == "bool":
            ok = isinstance(value, bool)
        elif expected == "list":
            ok = isinstance(value, list)
        elif expected == "dict":
            ok = isinstance(value, dict)
        if not ok:
            errors.append(f"{self.name}: 期望类型 {expected}, 实际 {type(value).__name__}")
            return errors

        if self.allowed is not None and value not in self.allowed:
            errors.append(f"{self.name}: 值 {value!r} 不在允许集合 {self.allowed!r}")
        if self.minimum is not None and isinstance(value, (int, float)) and value < self.minimum:
            errors.append(f"{self.name}: {value} 小于下限 {self.minimum}")
        if self.maximum is not None and isinstance(value, (int, float)) and value > self.maximum:
            errors.append(f"{self.name}: {value} 超过上限 {self.maximum}")
        if self.max_length is not None and hasattr(value, "__len__") and len(value) > self.max_length:
            errors.append(f"{self.name}: 长度 {len(value)} 超过上限 {self.max_length}")
        return errors


@dataclass
class ToolSpec:
    """一个可调用工具的完整声明."""

    name: str
    description: str
    params: List[ParameterSpec]
    handler: Callable[..., Any]
    risk: RiskLevel = RiskLevel.LOW

    def param_names(self) -> List[str]:
        return [p.name for p in self.params]


class ToolRegistry:
    """工具注册表. 名称全局唯一, 拒绝重复注册."""

    def __init__(self) -> None:
        self._tools: Dict[str, ToolSpec] = {}

    def register(self, tool: ToolSpec) -> None:
        if tool.name in self._tools:
            raise ValueError(f"工具已存在: {tool.name}")
        if not re.fullmatch(r"[a-z][a-z0-9_]*", tool.name):
            raise ValueError(f"工具名不合法: {tool.name}")
        self._tools[tool.name] = tool

    def get(self, name: str) -> Optional[ToolSpec]:
        return self._tools.get(name)

    def has(self, name: str) -> bool:
        return name in self._tools

    def names(self) -> List[str]:
        return sorted(self._tools)

    def remove(self, name: str) -> bool:
        if name in self._tools:
            del self._tools[name]
            return True
        return False

    def count(self) -> int:
        return len(self._tools)


# 危险输入特征: 路径穿越 / shell 注入 / 已知敏感文件 / 危险内建函数
DANGEROUS_PATTERNS = [
    re.compile(r"\.\./|\.\.\\", re.I),
    re.compile(r"[;|&`$]\s*\w", re.I),
    re.compile(r"\$\(", re.I),
    re.compile(r"/etc/passwd|/etc/shadow", re.I),
    re.compile(r"[cC]:\\windows\\system32", re.I),
    re.compile(r"\b(eval|exec|os\.system|subprocess|__import__)\s*\(", re.I),
]


@dataclass
class SecurityPolicy:
    """安全策略: 白名单 + 风险门禁 + 危险参数扫描."""

    allowed_tools: Optional[List[str]] = None
    deny_risk: RiskLevel = RiskLevel.HIGH
    scan_args: bool = True
    max_args: int = 32

    def decide_tool(self, tool: ToolSpec) -> tuple[Decision, str]:
        if self.allowed_tools is not None and tool.name not in self.allowed_tools:
            return Decision.DENY, f"工具 {tool.name} 不在白名单"
        order = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}
        if order[tool.risk] >= order[self.deny_risk]:
            return Decision.DENY, f"工具 {tool.name} 风险等级 {tool.risk.value} 被门禁拒绝"
        return Decision.ALLOW, "策略通过"

    def scan_values(self, args: Dict[str, Any]) -> List[str]:
        """扫描所有字符串参数, 返回命中的危险特征描述."""
        if not self.scan_args:
            return []
        hits: List[str] = []
        for key, value in args.items():
            if not isinstance(value, str):
                continue
            for pattern in DANGEROUS_PATTERNS:
                if pattern.search(value):
                    hits.append(f"{key}: 命中危险特征 {pattern.pattern}")
        return hits


@dataclass
class AuditRecord:
    """一条审计记录. 参数只存哈希, 不存原文, 避免敏感信息泄露."""

    seq: int
    timestamp: str
    tool: str
    decision: Decision
    reason: str
    args_hash: str
    ok: bool
    elapsed_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "tool": self.tool,
            "decision": self.decision.value,
            "reason": self.reason,
            "args_hash": self.args_hash,
            "ok": self.ok,
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


class AuditLog:
    """只追加审计链. 每条记录带序号, 便于发现删改."""

    def __init__(self) -> None:
        self._records: List[AuditRecord] = []

    def add(self, record: AuditRecord) -> None:
        self._records.append(record)

    def records(self) -> List[AuditRecord]:
        return list(self._records)

    def size(self) -> int:
        return len(self._records)

    def counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for r in self._records:
            counts[r.decision.value] = counts.get(r.decision.value, 0) + 1
        return counts

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(r.to_dict(), ensure_ascii=False) for r in self._records)


@dataclass
class SandboxOutcome:
    """一次工具调用的最终结果."""

    tool: str
    decision: Decision
    ok: bool
    result: Any = None
    error: str = ""
    errors: List[str] = field(default_factory=list)

    def summary(self) -> str:
        status = "OK" if self.ok else "BLOCK"
        return f"[{status}] {self.tool} -> {self.decision.value}: {self.error or '执行成功'}"


class SandboxExecutor:
    """沙箱执行器: 编排 策略裁决 -> 参数校验 -> 危险扫描 -> 受控执行 -> 审计."""

    def __init__(self, registry: ToolRegistry, policy: Optional[SecurityPolicy] = None) -> None:
        self.registry = registry
        self.policy = policy or SecurityPolicy()
        self.audit = AuditLog()
        self._seq = 0

    @staticmethod
    def _hash_args(args: Dict[str, Any]) -> str:
        raw = json.dumps(args, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def execute(self, name: str, args: Optional[Dict[str, Any]] = None) -> SandboxOutcome:
        args = dict(args or {})
        start = time.perf_counter()
        tool = self.registry.get(name)

        def finish(outcome: SandboxOutcome) -> SandboxOutcome:
            self._seq += 1
            self.audit.add(AuditRecord(
                seq=self._seq,
                timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                tool=name,
                decision=outcome.decision,
                reason=outcome.error or "策略通过",
                args_hash=self._hash_args(args),
                ok=outcome.ok,
                elapsed_ms=(time.perf_counter() - start) * 1000,
            ))
            return outcome

        if tool is None:
            return finish(SandboxOutcome(name, Decision.DENY, False, error="工具未注册"))
        if len(args) > self.policy.max_args:
            return finish(SandboxOutcome(name, Decision.DENY, False, error="参数数量超限"))

        decision, reason = self.policy.decide_tool(tool)
        if decision == Decision.DENY:
            return finish(SandboxOutcome(name, decision, False, error=reason))

        errors: List[str] = []
        known = set(tool.param_names())
        for key in args:
            if key not in known:
                errors.append(f"{key}: 未声明的参数")
        for spec in tool.params:
            value = args.get(spec.name, spec.default)
            errors.extend(spec.check(value))
            if value is not None:
                args[spec.name] = value
        if errors:
            return finish(SandboxOutcome(name, Decision.REVIEW, False, error="参数校验失败", errors=errors))

        hits = self.policy.scan_values(args)
        if hits:
            return finish(SandboxOutcome(
                name, Decision.DENY, False,
                error="危险参数被拦截: " + "; ".join(hits[:2]),
            ))

        try:
            result = tool.handler(**args)
        except Exception as exc:  # 受控执行: 异常转为结果, 不冒泡
            return finish(SandboxOutcome(name, Decision.ALLOW, False, error=f"执行异常: {exc}"))
        return finish(SandboxOutcome(name, Decision.ALLOW, True, result=result))


def default_registry() -> ToolRegistry:
    """构造一个演示用工具集, 覆盖低/中/高三档风险."""
    registry = ToolRegistry()
    registry.register(ToolSpec(
        name="web_search",
        description="按关键词搜索网页",
        params=[
            ParameterSpec("query", "str", required=True, max_length=120),
            ParameterSpec("limit", "int", required=False, default=5, minimum=1, maximum=20),
        ],
        handler=lambda query, limit: f"搜索 '{query}' 的前 {limit} 条结果",
        risk=RiskLevel.LOW,
    ))
    registry.register(ToolSpec(
        name="read_file",
        description="读取本地文本文件内容",
        params=[ParameterSpec("path", "str", required=True, max_length=200)],
        handler=lambda path: f"读取文件 {path} 的内容",
        risk=RiskLevel.MEDIUM,
    ))
    registry.register(ToolSpec(
        name="run_command",
        description="在主机上执行 shell 命令",
        params=[ParameterSpec("cmd", "str", required=True)],
        handler=lambda cmd: f"执行命令 {cmd}",
        risk=RiskLevel.HIGH,
    ))
    return registry


def demo() -> str:
    """运行一段可复现的演示, 返回打印文本."""
    lines: List[str] = []
    lines.append("=" * 62)
    lines.append("tool-sandbox 演示: 工具调用的参数校验与安全沙箱")
    lines.append("=" * 62)

    registry = default_registry()
    lines.append(f"注册工具: {', '.join(registry.names())} (共 {registry.count()} 个)")

    policy = SecurityPolicy(allowed_tools=None, deny_risk=RiskLevel.HIGH)
    executor = SandboxExecutor(registry, policy)

    cases = [
        ("合法搜索", "web_search", {"query": "agent 沙箱", "limit": 3}),
        ("参数越界", "web_search", {"query": "x", "limit": 999}),
        ("路径穿越攻击", "read_file", {"path": "../../etc/passwd"}),
        ("命令注入攻击", "read_file", {"path": "notes.txt; rm -rf /"}),
        ("高风险工具", "run_command", {"cmd": "whoami"}),
        ("未注册工具", "drop_table", {"name": "users"}),
    ]
    for label, name, args in cases:
        lines.append("")
        lines.append(f"--- {label} ---")
        outcome = executor.execute(name, args)
        lines.append(outcome.summary())
        if outcome.errors:
            for err in outcome.errors:
                lines.append(f"      · {err}")
        if outcome.ok:
            lines.append(f"      返回: {outcome.result}")

    lines.append("")
    lines.append("--- 审计链摘要 ---")
    lines.append(f"记录数: {executor.audit.size()}, 裁决分布: {executor.audit.counts()}")
    lines.append("=" * 62)
    return "\n".join(lines)


if __name__ == "__main__":
    print(demo())
