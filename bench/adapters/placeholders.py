"""Placeholder adapters for competitors scheduled for phase 2 (after reviewing first two-tool results)."""

from pathlib import Path
from typing import List, Optional, Tuple

from .base import ExecResult, ToolAdapter, ToolContext


class PlaceholderAdapter(ToolAdapter):
    def __init__(self, name: str, display_name: str, version: str = "pending-pin"):
        self.name = name
        self.display_name = display_name
        self.version = version

    def setup(self, ctx: ToolContext) -> Tuple[int, float, str]:
        return 0, 0.0, "NOT TESTED yet (queued for phase 2 after first two-tool review)"

    def run_agent(
        self,
        ctx: ToolContext,
        argv: List[str],
        profile: str = "github",
        cwd: Optional[Path] = None,
        timeout: int = 30,
    ) -> ExecResult:
        raise NotImplementedError

    def test_same_uid_read(self, ctx: ToolContext) -> Tuple[bool, str]:
        raise NotImplementedError

    def test_same_uid_use(self, ctx: ToolContext) -> Tuple[bool, str]:
        raise NotImplementedError

