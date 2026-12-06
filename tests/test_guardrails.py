"""Unit tests for agentic_guardrails."""

import json
import tempfile
import unittest
from pathlib import Path

from agentic_guardrails import Severity, audit_repository, generate_baseline_policies
from agentic_guardrails.cli import main


class TestAgenticGuardrails(unittest.TestCase):
    def test_detects_mcp_secret_ci_automerge_and_wildcard_egress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".mcp.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "github": {
                                "command": "npx",
                                "env": {
                                    "GITHUB_TOKEN": "ghp_1234567890abcdefghij",
                                    "PASSTHROUGH": "*",
                                },
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "agent-pr.yml").write_text(
                """
on: pull_request_target
permissions: write-all
jobs:
  merge:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: gh pr merge --auto --squash
""",
                encoding="utf-8",
            )
            (root / ".github" / "egress-allowlist.json").write_text(
                json.dumps({"mode": "unrestricted", "allowlist": ["*"]}),
                encoding="utf-8",
            )
            (root / ".github" / "branch-protection.json").write_text(
                json.dumps({"allow_auto_merge": True, "required_approving_review_count": 0}),
                encoding="utf-8",
            )

            report = audit_repository(root)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertFalse(report.passed)
            self.assertIn("MCP-001", rule_ids)
            self.assertIn("MCP-002", rule_ids)
            self.assertIn("CI-001", rule_ids)
            self.assertIn("CI-002", rule_ids)
            self.assertIn("EGR-001", rule_ids)
            self.assertIn("EGR-002", rule_ids)
            self.assertIn("BR-001", rule_ids)
            self.assertEqual(main(["audit", str(root), "--fail-on", "critical"]), 1)

    def test_hardened_repo_passes_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            generate_baseline_policies(root)
            (root / ".mcp.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "docs": {
                                "url": "https://mcp.example.com/sse",
                                "env": {"API_KEY": "${DOCS_API_KEY}"},
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            report = audit_repository(root)
            self.assertTrue(report.passed)
            self.assertEqual(report.score, 100)
            self.assertEqual(report.findings, [])
            self.assertEqual(main(["audit", str(root), "--format", "json"]), 0)


if __name__ == "__main__":
    unittest.main()
