import sys
import os
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from tool_sandbox import (
    AuditLog, AuditRecord, Decision, ParameterSpec, RiskLevel,
    SandboxExecutor, SecurityPolicy, ToolRegistry, ToolSpec,
    default_registry, demo,
)


class TestParameterSpec(unittest.TestCase):
    def test_required_missing(self):
        spec = ParameterSpec("query", "str", required=True)
        self.assertTrue(any("缺少必填" in e for e in spec.check(None)))

    def test_optional_none_ok(self):
        spec = ParameterSpec("limit", "int", required=False, default=5)
        self.assertEqual(spec.check(None), [])

    def test_type_mismatch(self):
        spec = ParameterSpec("limit", "int")
        self.assertTrue(spec.check("5"))
        self.assertEqual(spec.check(5), [])

    def test_bool_not_int(self):
        spec = ParameterSpec("n", "int")
        self.assertTrue(spec.check(True))

    def test_range_and_allowed(self):
        spec = ParameterSpec("n", "int", minimum=1, maximum=10, allowed=[2, 4, 6])
        self.assertEqual(spec.check(4), [])
        self.assertTrue(spec.check(8))   # 超范围
        self.assertTrue(spec.check(3))   # 不在 allowed

    def test_max_length(self):
        spec = ParameterSpec("q", "str", max_length=3)
        self.assertEqual(spec.check("abc"), [])
        self.assertTrue(spec.check("abcd"))


class TestToolRegistry(unittest.TestCase):
    def test_register_and_get(self):
        r = ToolRegistry()
        r.register(ToolSpec("ping", "探测", [], lambda: "pong"))
        self.assertTrue(r.has("ping"))
        self.assertEqual(r.get("ping").handler(), "pong")

    def test_duplicate_rejected(self):
        r = ToolRegistry()
        r.register(ToolSpec("ping", "探测", [], lambda: "pong"))
        with self.assertRaises(ValueError):
            r.register(ToolSpec("ping", "重复", [], lambda: None))

    def test_invalid_name(self):
        r = ToolRegistry()
        with self.assertRaises(ValueError):
            r.register(ToolSpec("Bad-Name", "x", [], lambda: None))

    def test_remove_and_count(self):
        r = default_registry()
        self.assertEqual(r.count(), 3)
        self.assertTrue(r.remove("web_search"))
        self.assertFalse(r.remove("web_search"))
        self.assertEqual(r.count(), 2)


class TestSecurityPolicy(unittest.TestCase):
    def test_whitelist_deny(self):
        p = SecurityPolicy(allowed_tools=["web_search"])
        d, _ = p.decide_tool(default_registry().get("read_file"))
        self.assertEqual(d, Decision.DENY)

    def test_risk_gate(self):
        p = SecurityPolicy(deny_risk=RiskLevel.HIGH)
        d, _ = p.decide_tool(default_registry().get("run_command"))
        self.assertEqual(d, Decision.DENY)
        d2, _ = p.decide_tool(default_registry().get("web_search"))
        self.assertEqual(d2, Decision.ALLOW)

    def test_scan_path_traversal(self):
        p = SecurityPolicy()
        hits = p.scan_values({"path": "../../etc/passwd"})
        self.assertTrue(hits)

    def test_scan_clean_value(self):
        p = SecurityPolicy()
        self.assertEqual(p.scan_values({"path": "notes.txt"}), [])

    def test_scan_disabled(self):
        p = SecurityPolicy(scan_args=False)
        self.assertEqual(p.scan_values({"path": "../secret"}), [])


class TestSandboxExecutor(unittest.TestCase):
    def test_valid_call(self):
        ex = SandboxExecutor(default_registry())
        out = ex.execute("web_search", {"query": "ai", "limit": 2})
        self.assertTrue(out.ok)
        self.assertIn("ai", out.result)

    def test_default_applied(self):
        ex = SandboxExecutor(default_registry())
        out = ex.execute("web_search", {"query": "ai"})
        self.assertTrue(out.ok)
        self.assertIn("5", out.result)

    def test_unknown_tool(self):
        ex = SandboxExecutor(default_registry())
        out = ex.execute("nope", {})
        self.assertFalse(out.ok)
        self.assertEqual(out.decision, Decision.DENY)

    def test_bad_param_review(self):
        ex = SandboxExecutor(default_registry())
        out = ex.execute("web_search", {"query": "x", "limit": 999})
        self.assertFalse(out.ok)
        self.assertEqual(out.decision, Decision.REVIEW)
        self.assertTrue(out.errors)

    def test_danger_blocked(self):
        ex = SandboxExecutor(default_registry())
        out = ex.execute("read_file", {"path": "../../etc/passwd"})
        self.assertFalse(out.ok)
        self.assertEqual(out.decision, Decision.DENY)

    def test_high_risk_blocked(self):
        ex = SandboxExecutor(default_registry())
        out = ex.execute("run_command", {"cmd": "whoami"})
        self.assertFalse(out.ok)

    def test_extra_param_rejected(self):
        ex = SandboxExecutor(default_registry())
        out = ex.execute("web_search", {"query": "x", "evil": 1})
        self.assertFalse(out.ok)
        self.assertTrue(any("未声明" in e for e in out.errors))

    def test_exception_contained(self):
        r = ToolRegistry()
        r.register(ToolSpec("boom", "x", [], lambda: 1 / 0))
        out = SandboxExecutor(r).execute("boom", {})
        self.assertFalse(out.ok)
        self.assertIn("执行异常", out.error)

    def test_audit_chain(self):
        ex = SandboxExecutor(default_registry())
        ex.execute("web_search", {"query": "a"})
        ex.execute("nope", {})
        self.assertEqual(ex.audit.size(), 2)
        recs = ex.audit.records()
        self.assertEqual([r.seq for r in recs], [1, 2])
        self.assertTrue(recs[0].ok)
        self.assertFalse(recs[1].ok)

    def test_audit_no_plaintext(self):
        ex = SandboxExecutor(default_registry())
        ex.execute("web_search", {"query": "secret_password"})
        self.assertNotIn("secret_password", ex.audit.to_jsonl())


class TestAuditLog(unittest.TestCase):
    def test_counts(self):
        log = AuditLog()
        log.add(AuditRecord(1, "t", "a", Decision.ALLOW, "", "h", True, 1.0))
        log.add(AuditRecord(2, "t", "b", Decision.DENY, "", "h", False, 1.0))
        self.assertEqual(log.counts(), {"allow": 1, "deny": 1})

    def test_demo_runs(self):
        text = demo()
        self.assertIn("tool-sandbox 演示", text)
        self.assertIn("审计链摘要", text)


if __name__ == "__main__":
    unittest.main()
