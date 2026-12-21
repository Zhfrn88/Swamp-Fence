"""Adaptive novelty-mission scheduling for bounded autonomous audits."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class NoveltyScheduler:
    """Choose high-value missions without letting one hypothesis monopolize a run."""

    missions: list[dict[str, Any]] = field(default_factory=list)
    attempts: dict[str, int] = field(default_factory=dict)
    completed: set[str] = field(default_factory=set)

    def choose(self) -> dict[str, Any] | None:
        candidates = [
            m for m in self.missions
            if str(m.get("mission_id") or "") not in self.completed
        ]
        if not candidates:
            return None
        candidates.sort(
            key=lambda m: (
                -(float(m.get("priority") or 0.0) - 18.0 * self.attempts.get(str(m.get("mission_id") or ""), 0)),
                str(m.get("mission_id") or ""),
            )
        )
        chosen = dict(candidates[0])
        mission_id = str(chosen.get("mission_id") or "")
        chosen["attempt"] = self.attempts.get(mission_id, 0) + 1
        return chosen

    def observe(
        self,
        *,
        mission_id: str | None,
        track_status: str,
        experiment_count: int,
        outcome: str = "executed",
    ) -> None:
        mid = str(mission_id or "").strip()
        if not mid:
            return
        self.attempts[mid] = self.attempts.get(mid, 0) + 1
        if (
            str(track_status).upper() == "COMPLETE"
            and experiment_count > 0
            and str(outcome).lower() in {"candidate_violation", "confirmed"}
        ):
            self.completed.add(mid)

    def snapshot(self) -> dict[str, Any]:
        return {
            "attempts": dict(self.attempts),
            "completed": sorted(self.completed),
            "remaining": max(0, len(self.missions) - len(self.completed)),
        }
