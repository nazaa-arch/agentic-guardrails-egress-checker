"""Policy checks for MCP secret isolation, CI anti-auto-merge, and egress allowlists."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .models import SEVERITY_PENALTY, AuditReport, Finding, Severity

IGNORED_DIRS = {".git", "node_modules", "__pycache__", ".venv", ".next"}

SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
)

MCP_CONFIG_NAMES = {".mcp.json", "mcp_config.json", "mcp.json"}
ENV_REF_RE = re.compile(r"^\$\{?[A-Z0-9_]+\}?$")


def _looks_like_secret(val: str) -> bool:
    if ENV_REF_RE.match(val.strip()):
        return False
    return any(pattern.search(val) for pattern in SECRET_PATTERNS)


def _check_mcp_config(path: Path, rel_path: str, findings: list[Finding]) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        findings.append(
            Finding(
                rule_id="MCP-000",
                severity=Severity.MEDIUM,
                category="mcp_isolation",
                file_path=rel_path,
                message="Invalid JSON in MCP configuration file.",
                remediation="Fix JSON syntax so MCP secret isolation can be audited.",
            )
        )
        return

    servers = data.get("mcpServers", data.get("servers", {}))
    if not isinstance(servers, dict):
        return

    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        env = cfg.get("env", {})
        if isinstance(env, dict):
            for key, value in env.items():
                val_str = str(value)
                if val_str == "*":
                    findings.append(
                        Finding(
                            rule_id="MCP-002",
                            severity=Severity.HIGH,
                            category="mcp_isolation",
                            file_path=rel_path,
                            message=f"MCP server '{server_name}' uses wildcard env passthrough ('{key}: *').",
                            remediation="Explicitly list only required environment variable references (e.g. '${API_TOKEN}').",
                        )
                    )
                elif _looks_like_secret(val_str):
                    findings.append(
                        Finding(
                            rule_id="MCP-001",
                            severity=Severity.CRITICAL,
                            category="mcp_isolation",
                            file_path=rel_path,
                            message=f"Hardcoded secret detected in MCP server '{server_name}' env '{key}'.",
                            remediation="Replace literal secret with an environment placeholder and scoped secret manager.",
                        )
                    )
        url = str(cfg.get("url", ""))
        if url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
            findings.append(
                Finding(
                    rule_id="MCP-003",
                    severity=Severity.HIGH,
                    category="mcp_isolation",
                    file_path=rel_path,
                    message=f"Remote MCP server '{server_name}' uses unencrypted HTTP transport ({url}).",
                    remediation="Enforce HTTPS for remote MCP server endpoints.",
                )
            )


def _check_workflow_yaml(path: Path, rel_path: str, findings: list[Finding]) -> None:
    content = path.read_text(encoding="utf-8", errors="ignore")
    lower = content.lower()

    if "pull_request_target" in lower and "github.event.pull_request.head" in lower:
        findings.append(
            Finding(
                rule_id="CI-001",
                severity=Severity.CRITICAL,
                category="ci_guardrails",
                file_path=rel_path,
                message="Workflow uses 'pull_request_target' while checking out untrusted PR head ref.",
                remediation="Use 'pull_request' with read-only permissions or isolate untrusted PR checkout.",
            )
        )

    if re.search(r"gh\s+pr\s+merge\b.*--auto|enablepullrequestautomerge", lower):
        findings.append(
            Finding(
                rule_id="CI-002",
                severity=Severity.HIGH,
                category="ci_guardrails",
                file_path=rel_path,
                message="Workflow enables automated PR merging (--auto / autoMerge), violating human-review guardrails.",
                remediation="Remove auto-merge commands from agent workflows and require human approval.",
            )
        )

    if "permissions: write-all" in lower or (
        "contents: write" in lower and "pull-requests: write" in lower and "copilot" in lower
    ):
        findings.append(
            Finding(
                rule_id="CI-003",
                severity=Severity.HIGH,
                category="ci_guardrails",
                file_path=rel_path,
                message="Overly broad GitHub Actions write permissions configured for workflow.",
                remediation="Scope workflow permissions to least privilege (e.g. 'contents: read').",
            )
        )


def _check_egress_and_branch_policy(root: Path, findings: list[Finding]) -> int:
    scanned = 0
    egress_files = [
        root / ".github" / "egress-allowlist.json",
        root / "egress-allowlist.json",
        root / "agent-policy.json",
    ]
    found_egress = False
    for candidate in egress_files:
        if not candidate.is_file():
            continue
        found_egress = True
        scanned += 1
        rel = candidate.relative_to(root).as_posix()
        try:
            policy = json.loads(candidate.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            findings.append(
                Finding(
                    rule_id="EGR-000",
                    severity=Severity.MEDIUM,
                    category="egress_policy",
                    file_path=rel,
                    message="Malformed JSON in egress allowlist policy.",
                    remediation="Ensure egress policy is valid JSON.",
                )
            )
            continue

        mode = str(policy.get("mode", "")).lower()
        allowlist = policy.get("allowlist", [])
        if mode != "allowlist":
            findings.append(
                Finding(
                    rule_id="EGR-001",
                    severity=Severity.HIGH,
                    category="egress_policy",
                    file_path=rel,
                    message=f"Agent egress mode is '{mode or 'unset'}' instead of strict 'allowlist'.",
                    remediation="Set '\"mode\": \"allowlist\"' with explicit allowed domains.",
                )
            )
        if any(str(entry).strip() in ("*", "0.0.0.0/0", "*.*") for entry in allowlist):
            findings.append(
                Finding(
                    rule_id="EGR-002",
                    severity=Severity.CRITICAL,
                    category="egress_policy",
                    file_path=rel,
                    message="Wildcard domain/CIDR detected in agent egress allowlist.",
                    remediation="Replace wildcard entries with specific domains (e.g. 'pypi.org', 'registry.npmjs.org').",
                )
            )

    if not found_egress:
        findings.append(
            Finding(
                rule_id="EGR-003",
                severity=Severity.MEDIUM,
                category="egress_policy",
                file_path=".",
                message="No agent egress allowlist file found (.github/egress-allowlist.json or agent-policy.json).",
                remediation="Run 'init-policy' to create a strict egress allowlist and branch protection baseline.",
            )
        )

    bp_path = root / ".github" / "branch-protection.json"
    if bp_path.is_file():
        scanned += 1
        rel = bp_path.relative_to(root).as_posix()
        try:
            bp = json.loads(bp_path.read_text(encoding="utf-8"))
            if bp.get("allow_auto_merge", False) is True:
                findings.append(
                    Finding(
                        rule_id="BR-001",
                        severity=Severity.CRITICAL,
                        category="branch_protection",
                        file_path=rel,
                        message="Branch protection permits 'allow_auto_merge: true' for PRs.",
                        remediation="Set 'allow_auto_merge' to false so background agents cannot self-merge.",
                    )
                )
            approvals = int(bp.get("required_approving_review_count", 0))
            if approvals < 1:
                findings.append(
                    Finding(
                        rule_id="BR-002",
                        severity=Severity.HIGH,
                        category="branch_protection",
                        file_path=rel,
                        message="Branch protection requires fewer than 1 human approving review.",
                        remediation="Set 'required_approving_review_count' to at least 1.",
                    )
                )
        except (json.JSONDecodeError, ValueError):
            findings.append(
                Finding(
                    rule_id="BR-000",
                    severity=Severity.MEDIUM,
                    category="branch_protection",
                    file_path=rel,
                    message="Invalid branch-protection.json syntax.",
                    remediation="Fix JSON structure in .github/branch-protection.json.",
                )
            )
    else:
        findings.append(
            Finding(
                rule_id="BR-003",
                severity=Severity.MEDIUM,
                category="branch_protection",
                file_path=".github/branch-protection.json",
                message="Missing .github/branch-protection.json policy declaration.",
                remediation="Run 'init-policy' to declare anti-auto-merge branch protection rules.",
            )
        )
    return scanned


def audit_repository(target_dir: str | Path) -> AuditReport:
    """Audit a repository for MCP secret isolation, CI anti-auto-merge, and egress policies."""
    root = Path(target_dir).resolve()
    findings: list[Finding] = []
    files_scanned = 0

    for path in sorted(root.rglob("*")):
        if any(part in IGNORED_DIRS - {".github"} for part in path.parts):
            continue
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if path.name in MCP_CONFIG_NAMES:
            files_scanned += 1
            _check_mcp_config(path, rel, findings)
        elif ".github/workflows/" in rel and path.suffix in {".yml", ".yaml"}:
            files_scanned += 1
            _check_workflow_yaml(path, rel, findings)

    files_scanned += _check_egress_and_branch_policy(root, findings)

    penalty = sum(SEVERITY_PENALTY[f.severity] for f in findings)
    score = max(0, 100 - penalty)
    has_blocking = any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings)
    return AuditReport(
        target_dir=str(root),
        score=score,
        passed=not has_blocking,
        files_scanned=files_scanned,
        findings=findings,
    )


def generate_baseline_policies(target_dir: str | Path) -> list[Path]:
    """Write hardened .github/egress-allowlist.json and .github/branch-protection.json."""
    root = Path(target_dir).resolve()
    gh_dir = root / ".github"
    gh_dir.mkdir(parents=True, exist_ok=True)

    egress_file = gh_dir / "egress-allowlist.json"
    egress_file.write_text(
        json.dumps(
            {
                "mode": "allowlist",
                "deny_private_cidrs": True,
                "allowlist": ["github.com", "api.github.com", "pypi.org", "registry.npmjs.org"],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    bp_file = gh_dir / "branch-protection.json"
    bp_file.write_text(
        json.dumps(
            {
                "branch": "main",
                "allow_auto_merge": False,
                "required_approving_review_count": 1,
                "dismiss_stale_reviews": True,
                "require_code_owner_reviews": True,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return [egress_file, bp_file]
