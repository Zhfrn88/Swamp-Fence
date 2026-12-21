"""Small file-backed control plane for supervised autonomous runs."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any


class SupervisorControl:
    """Allow a researcher to pause, resume, stop, or steer a running audit safely."""

    def __init__(self, traces_dir: Path) -> None:
        self.traces_dir = Path(traces_dir).resolve()
        self.traces_dir.mkdir(parents=True, exist_ok=True)
        self.command_file = self.traces_dir / "supervisor_control.jsonl"
        self.status_file = self.traces_dir / "supervisor_status.json"
        self.cursor_file = self.traces_dir / "supervisor_cursor.json"
        self._cursor = self._load_cursor()

    def _load_cursor(self) -> int:
        try:
            doc = json.loads(self.cursor_file.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                return max(0, int(doc.get("cursor") or 0))
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            pass
        return 0

    def _save_cursor(self, cursor: int) -> None:
        tmp = self.cursor_file.with_suffix(".tmp")
        tmp.write_text(json.dumps({"cursor": max(0, int(cursor))}), encoding="utf-8")
        os.replace(tmp, self.cursor_file)

    def reset_cursor_to_end(self) -> None:
        """Advance cursor past stale commands from previous runs before starting a new run."""
        if not self.command_file.is_file():
            self._cursor = 0
        else:
            try:
                self._cursor = len(self.command_file.read_text(encoding="utf-8", errors="replace").splitlines())
            except OSError:
                self._cursor = 0
        self._save_cursor(self._cursor)

    def publish(self, command: str, *, text: str = "") -> Path:
        cmd = str(command or "").strip().lower()
        if cmd not in {"pause", "resume", "stop", "steer"}:
            raise ValueError("command must be pause, resume, stop, or steer")
        self.command_file.parent.mkdir(parents=True, exist_ok=True)
        with self.command_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"command": cmd, "text": str(text or ""), "created_at": time.time()}) + "\n")
        return self.command_file

    def poll(self) -> list[dict[str, Any]]:
        if not self.command_file.is_file():
            return []
        try:
            lines = self.command_file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        if self._cursor > len(lines):
            # File was truncated or rotated externally.
            self._cursor = 0
        events: list[dict[str, Any]] = []
        for line in lines[self._cursor :]:
            try:
                doc = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(doc, dict):
                events.append(doc)
        if len(lines) != self._cursor:
            self._cursor = len(lines)
            self._save_cursor(self._cursor)
        return events

    def write_status(self, *, state: str, run_id: str, detail: str = "") -> None:
        payload = {"state": state, "run_id": run_id, "detail": detail, "updated_at": time.time()}
        tmp = self.status_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.status_file)

    def read_status(self) -> dict[str, Any]:
        try:
            value = json.loads(self.status_file.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}
