"""Test helpers: temporary git repositories and report factories.

Unit tests use mocks (no LLM). The pipeline tests use real git repositories
and a fake `claude` executable: they exercise the real scripts end to end,
but they are NOT multi-agent integration tests with a real model.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SRC = Path(__file__).resolve().parents[2]
SCRIPTS = SRC / "agent-platform" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import aplib  # noqa: E402

SHA = "a" * 40


def run(cmd, cwd=None, env=None, check=False):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=check)


def git(repo: Path, *args: str) -> str:
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    return run(["git", "-C", str(repo), *args], env=env, check=True).stdout.strip()


class TempRepo:
    """A git repository containing a copy of the platform (policies + scripts)."""

    def __init__(self, with_platform: bool = True):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)
        git(self.path, "init", "-q", "-b", "main")
        if with_platform:
            shutil.copytree(SRC / "agent-platform", self.path / "agent-platform",
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".generated-manifest.json"))
            shutil.copytree(SRC / ".agents", self.path / ".agents")
            shutil.copytree(SRC / ".claude", self.path / ".claude")
        self.write("README.md", "# demo\n")
        self.commit("base")

    def write(self, rel: str, text: str) -> None:
        p = self.path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def commit(self, msg: str) -> str:
        git(self.path, "add", "-A")
        git(self.path, "commit", "-q", "-m", msg, "--allow-empty")
        return git(self.path, "rev-parse", "HEAD")

    def close(self):
        self.tmp.cleanup()


def finding(**over) -> dict:
    f = {"id": "SEC-001", "severity": "LOW", "category": "security", "title": "Minor hardening",
         "file": "src/a.ts", "line": 3, "evidence": "code excerpt", "impact": "low",
         "recommendation": "do better", "confidence": "HIGH", "finding_type": "CONFIRMED", "blocking": False}
    f.update(over)
    return f


def report(agent: str, status: str = "PASS", findings=None, checks=None, sha: str = SHA, tier=None, **extra) -> dict:
    r = {"schema_version": "1.0", "agent": agent, "tier": tier if tier is not None else (4 if agent == "code-reviewer" else 5),
         "commit_sha": sha, "status": status, "summary": f"{agent} done",
         "findings": findings or [], "checks_executed": checks or [{"name": "manual-review", "status": "PASSED"}],
         "limitations": []}
    r.update(extra)
    return r


def static_report(sha: str = SHA, secret_status: str = "PASSED") -> dict:
    return report("static-analysis", tier=0, sha=sha,
                  checks=[{"name": "secret-scan", "tool": "builtin", "status": secret_status, "mandatory": True}])


def write_reports(directory: Path, reports: list[dict]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for r in reports:
        (directory / f"{r['agent']}.json").write_text(json.dumps(r), encoding="utf-8")


def impact(agents, sha: str = SHA) -> dict:
    return {"schema": "impact/1", "commit_sha": sha, "required_agents": list(agents), "files": []}
