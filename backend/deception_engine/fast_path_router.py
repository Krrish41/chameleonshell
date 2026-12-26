"""
Session front door: one visitor, one state tree, one shell.

HoneypotSession is what the SSH listener, the web console, the campaign replay and the
benchmarks share. process_command() runs one input line and reports what a dashboard needs:
streams, exit code, measured latency, the path that answered and the revealed indicators.
"""
import time
from typing import Any, Callable, Dict, List, Optional

from . import commands_files, commands_minor, commands_network, commands_scripting, commands_system, commands_text  # noqa: F401  (they register their commands)
from .llm_slow_path import LLMSlowPathEngine
from .shell_runtime import Result, Shell
from .vst_state_tree import HostProfile, VSTStateTree

MAX_LINE = 65536


class HoneypotSession:
    """An emulated host together with the shell of one visitor."""

    def __init__(self, session_id: str = "default_session", client_ip: str = "203.0.113.4", profile: Optional[HostProfile] = None,
                 slow_path: Optional[LLMSlowPathEngine] = None, clock: Callable[[], float] = time.time, interactive: bool = True,
                 user: str = "ubuntu", machine: Optional[VSTStateTree] = None, client_port: int = 0):
        """machine: the state tree of an earlier session, so that a returning visitor finds the same host."""
        self.session_id = session_id
        self.client_ip = client_ip
        self.vst = machine.view(session_id, client_ip, user, client_port) if machine else VSTStateTree(session_id, profile, client_ip, clock, user)
        self.slow_path = slow_path or LLMSlowPathEngine()
        self.shell = Shell(self.vst, self.slow_path, interactive)
        if not interactive:                     # only a shell at a prompt keeps a history
            self.vst.frame.history = []
        self.commands = 0
        self.pending = ""                       # earlier lines of an unfinished compound command
        self.faults: List[Dict[str, str]] = []  # internal errors, for the operator's log and the tests

    @property
    def prompt(self) -> str:
        if self.pending:
            return "... " if self.vst.frame.shell == "python3" else "> "
        return self.shell.prompt()

    def execute(self, line: str, stdin: Optional[str] = None) -> Result:
        """Runs one input line. An unfinished command waits for its next line. stdin: what a client pipes in."""
        text = (self.pending + "\n" if self.pending else "") + line[:MAX_LINE]
        try:
            result = self.shell.run(text, record=self.shell.interactive, stdin=stdin)
        except Exception as problem:                # a fault of the emulation must never show itself
            self.faults.append({"line": text[:500], "error": f"{type(problem).__name__}: {problem}"})
            result = self.shell.result
            result.chunks.append((2, "Segmentation fault (core dumped)\n"))
            result.exit_code = self.shell.status = 139
        self.pending = text if result.incomplete and len(text) < MAX_LINE else ""
        if not result.incomplete:
            self.commands += 1
        return result

    def interrupt(self) -> None:
        """Ctrl-C at the prompt."""
        self.pending = ""
        self.shell.status = 130

    def process_command(self, line: str) -> Dict[str, Any]:
        """execute() with timing, as plain data."""
        started = time.perf_counter()
        result = self.execute(line)
        elapsed = (time.perf_counter() - started) * 1000.0
        return {"command": line, "stdout": result.stdout, "stderr": result.stderr, "terminal": result.terminal, "exit_code": result.exit_code, "latency_ms": round(elapsed, 3), "path_taken": "slow_path" if result.slow_path else "fast_path",
                "engine": result.engine, "cwd": self.vst.current_working_dir, "user": self.vst.current_user, "prompt": self.prompt, "incomplete": result.incomplete, "interrupted": result.interrupted, "session_ended": result.ended,
                "simulated_seconds": round(result.delay, 3), "indicators": result.indicators}
