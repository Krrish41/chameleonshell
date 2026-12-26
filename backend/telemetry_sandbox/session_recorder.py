"""
Session recordings in the asciicast v2 format, which asciinema plays.

A recording with a folder is written while the session runs, so that a dropped connection or a
restart loses nothing.
"""
import json
import os
import re
import time
from typing import Any, Callable, Dict, List, Optional


class SessionRecorder:
    """Records what a visitor saw and typed."""

    def __init__(self, session_id: str, title: str = "", width: int = 100, height: int = 28, folder: Optional[str] = None, clock: Callable[[], float] = time.time):
        self.session_id = re.sub(r"[^\w.-]", "_", session_id)[:80] or "session"
        self.clock = clock
        self.started = clock()
        self.header = {"version": 2, "width": width, "height": height, "timestamp": int(self.started), "title": title or f"ChameleonShell session {self.session_id}", "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"}}
        self.events: List[List[Any]] = []
        self.folder = folder
        if folder:
            os.makedirs(folder, exist_ok=True)
            self._append(self.header)

    def _append(self, entry: Any) -> None:
        with open(os.path.join(self.folder, f"{self.session_id}.cast"), "a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def record(self, kind: str, data: str, at: Optional[float] = None) -> None:
        """kind is "o" for output and "i" for input, as in the asciicast format."""
        event = [round(max(0.0, self.clock() - self.started) if at is None else at, 6), kind, data]
        if self.folder:
            self._append(event)
        else:
            self.events.append(event)

    def record_output(self, data: str, at: Optional[float] = None) -> None:
        self.record("o", data, at)

    def export_dict(self) -> Dict[str, Any]:
        return {"header": self.header, "events": self.events}

    def export_cast(self) -> str:
        return "\n".join([json.dumps(self.header)] + [json.dumps(e, ensure_ascii=False) for e in self.events]) + "\n"


def cast_of_campaign(key: str, pace: float = 0.04) -> SessionRecorder:
    """Replays a campaign in a fresh session and records it as a person would have typed it."""
    from ..deception_engine import HoneypotSession
    from .attack_botnet_simulator import ATTACK_CAMPAIGNS

    campaign = ATTACK_CAMPAIGNS[key]
    session = HoneypotSession(f"replay-{key}", campaign["attacker_ip"])
    recorder = SessionRecorder(f"replay-{key}", campaign["name"])
    at = 0.4
    recorder.record_output(session.prompt, at)
    for command in campaign["commands"]:
        at += 0.6
        for start in range(0, len(command), 4):
            at += pace
            recorder.record_output(command[start:start + 4], at)
        at += 0.15
        recorder.record_output("\r\n", at)
        result = session.execute(command)
        at += min(result.delay, 1.5) + 0.05
        if result.terminal:
            recorder.record_output(result.terminal.replace("\n", "\r\n"), at)
        if result.ended:
            break
        recorder.record_output(session.prompt, at + 0.01)
    return recorder
