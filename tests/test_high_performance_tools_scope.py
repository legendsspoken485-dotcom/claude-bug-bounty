"""Tests confirming scope enforcement and autopilot guard checks apply to all tools."""

import os
import sys
import pytest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from tools.scope_checker import ScopeChecker
from memory.audit_log import AutopilotGuard, SafeMethodPolicy
from tools.lead_board import ingest
from tools.hunt import hunt_target


class TestHighPerformanceToolsScope:

    @pytest.mark.parametrize(
        "tool_name",
        ["nmap", "subfinder", "amass", "httpx", "masscan", "ffuf", "gobuster", "nuclei", "nikto"],
    )
    def test_scope_checker_allows_in_scope_and_rejects_out_of_scope(self, tool_name):
        checker = ScopeChecker(["target.com", "*.target.com"], excluded_domains=["blog.target.com"])

        in_scope_url = f"https://api.target.com/{tool_name}/v1"
        out_of_scope_url = f"https://evil-target.com/{tool_name}/scan"
        excluded_url = f"https://blog.target.com/{tool_name}"

        assert checker.is_in_scope(in_scope_url) is True
        assert checker.is_in_scope(out_of_scope_url) is False
        assert checker.is_in_scope(excluded_url) is False

    def test_autopilot_guard_and_safe_method_policy_enforced(self):
        guard = AutopilotGuard(circuit_threshold=2)
        policy = SafeMethodPolicy()

        assert policy.is_safe("GET") is True
        assert policy.is_safe("POST") is False

        res = guard.check_request("POST", "https://target.com/test")
        assert res["decision"] == "require_approval"

        guard.record_failure("target.com")
        guard.record_failure("target.com")
        res_tripped = guard.check_request("GET", "https://target.com/test")
        assert res_tripped["decision"] == "block"

    def test_hunt_target_rejects_out_of_scope(self, tmp_path, monkeypatch):
        targets_file = tmp_path / "selected_targets.json"
        targets_file.write_text('{"targets": [{"scope_domains": ["allowed.com", "*.allowed.com"]}]}')
        monkeypatch.setattr("tools.hunt.TARGETS_DIR", str(tmp_path))

        res = hunt_target("out-of-scope-domain.com", quick=True, recon_only=True)
        assert res["success"] is False

    def test_lead_board_ingest_filters_out_of_scope_leads(self, tmp_path):
        target = "target.com"
        recon_dir = tmp_path / "recon" / target
        recon_dir.mkdir(parents=True, exist_ok=True)
        urls_dir = recon_dir / "urls"
        urls_dir.mkdir(exist_ok=True)
        ports_dir = recon_dir / "ports"
        ports_dir.mkdir(exist_ok=True)
        dirs_dir = recon_dir / "dirs"
        dirs_dir.mkdir(exist_ok=True)
        nikto_dir = recon_dir / "nikto"
        nikto_dir.mkdir(exist_ok=True)

        (urls_dir / "all.txt").write_text(
            "https://sub.target.com/api\n"
            "https://evil.com/phish\n"
        )
        (ports_dir / "masscan.txt").write_text("open_port port:80 sub.target.com\nopen_port port:80 evil.com\n")
        (dirs_dir / "gobuster_test.txt").write_text("gobuster dir: /admin sub.target.com\ngobuster dir: /admin evil.com\n")
        (nikto_dir / "nikto_test.txt").write_text("nikto OSVDB-1234 sub.target.com\nnikto OSVDB-1234 evil.com\n")

        leads = ingest(target, str(recon_dir))
        evidences = [l["evidence"] for l in leads]

        assert any("sub.target.com" in ev for ev in evidences)
        assert not any("evil.com" in ev for ev in evidences)
