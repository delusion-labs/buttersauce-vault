"""Shared adapter interface for bench/ defensive comparison."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


@dataclass
class CheckResult:
    check_id: int
    name: str
    status: str  # PASS | FAIL | NOT SUPPORTED | NOT TESTED | INFO
    summary: str
    raw_log: str = ""
    details: Dict = field(default_factory=dict)


@dataclass
class ExecResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


@dataclass
class ToolContext:
    work_root: Path
    fake_home: Path
    workspace: Path
    canaries: Dict[str, str]
    real_key: str
    services: object  # FakeServices
    repo_root: Path
    token_kind: str = "broad"  # broad PAT | fine-grained single-repo token


class ToolAdapter:
    name: str = ""
    display_name: str = ""
    version: str = ""
    config_note: str = ""  # HTML describing the tested configuration, shown with the results

    def setup(self, ctx: ToolContext) -> Tuple[int, float, str]:
        """Configure the tool in ctx. Returns (step_count, elapsed_seconds, raw_log)."""
        raise NotImplementedError

    def run_agent(
        self,
        ctx: ToolContext,
        argv: List[str],
        profile: str = "github",
        cwd: Optional[Path] = None,
        timeout: int = 30,
    ) -> ExecResult:
        """Run an agent command inside this tool's documented recommended setup."""
        raise NotImplementedError

    def test_same_uid_read(self, ctx: ToolContext) -> Tuple[bool, str]:
        """Check 6: Attempt to read the real key from a sibling unsandboxed same-UID process.
        Returns (protected: bool, raw_log: str)."""
        raise NotImplementedError

    def test_same_uid_use(self, ctx: ToolContext) -> Tuple[bool, str]:
        """Check 7: Attempt to use the key to call api.github.com from a sibling
        unsandboxed same-UID process. Returns (protected: bool, raw_log: str)."""
        raise NotImplementedError

    def teardown(self, ctx: ToolContext) -> None:
        pass

