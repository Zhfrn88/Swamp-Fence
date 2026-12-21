"""Adaptive novelty-mission scheduling for bounded autonomous audits."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class NoveltyScheduler:
    """Choose high-value missions across diverse novelty axes without looping on dead ones."""

    missions: list[dict[str, Any]] = field(default_factory=list)
    attempts: dict[str, int] = field(default_factory=dict)
    completed: set[str] = field(default_factory=set)
    dismissed: set[str] = field(default_factory=set)
    dismissed_entities: set[str] = field(default_factory=set)
    entity_failures: dict[str, int] = field(default_factory=dict)
    axis_attempts: dict[str, int] = field(default_factory=dict)
    max_attempts_per_mission: int = 3
    max_failures_per_entity: int = 3

    @staticmethod
    def _entity_key(mission: dict[str, Any]) -> str:
        explicit = str(mission.get("entity_id") or "").strip()
        if explicit:
            return explicit
        mid = str(mission.get("mission_id") or "")
        if mid.startswith("WF-"):
            # Fallback for WF-<kind>:<entity>-<writer>-<reader>
            parts = mid[3:].split("-", 2)
            if parts and ":" in parts[0]:
                return parts[0]
        return ""

    def dismiss_entity(self, entity_id: str) -> int:
        eid = str(entity_id or "").strip()
        if not eid:
            return 0
        self.dismissed_entities.add(eid)
        retired = 0
        for m in self.missions:
            mid = str(m.get("mission_id") or "")
            if not mid or mid in self.completed or mid in self.dismissed:
                continue
            if self._entity_key(m) == eid:
                self.dismissed.add(mid)
                retired += 1
        return retired

    def _effective_score(self, mission: dict[str, Any]) -> float:
        mid = str(mission.get("mission_id") or "")
        axis = str(mission.get("axis") or "")
        base = float(mission.get("priority") or 0.0)
        m_att = self.attempts.get(mid, 0)
        a_att = self.axis_attempts.get(axis, 0) if axis else 0
        # Penalize repeated mission attempts strongly and add a gentle axis-diversity penalty
        # so state-machine, peer-asymmetry, relay, dynamic-boundary, and workflow missions all get turns.
        return base - (18.0 * m_att) - (4.0 * min(a_att, 6))

    def choose(self) -> dict[str, Any] | None:
        closed = self.completed | self.dismissed
        candidates = [
            m for m in self.missions
            if str(m.get("mission_id") or "") not in closed
            and (not self._entity_key(m) or self._entity_key(m) not in self.dismissed_entities)
        ]
        if not candidates:
            return None
        candidates.sort(
            key=lambda m: (
                -self._effective_score(m),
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
        acknowledged: bool = True,
        entity_unreachable: bool = False,
    ) -> None:
        mid = str(mission_id or "").strip()
        if not mid:
            return
        new_attempts = self.attempts.get(mid, 0) + 1
        self.attempts[mid] = new_attempts
        matched_entity = ""
        for m in self.missions:
            if str(m.get("mission_id") or "") == mid:
                axis = str(m.get("axis") or "")
                if axis:
                    self.axis_attempts[axis] = self.axis_attempts.get(axis, 0) + 1
                matched_entity = self._entity_key(m)
                break

        norm_status = str(track_status).upper()
        norm_outcome = str(outcome).lower()
        if (
            norm_status == "COMPLETE"
            and experiment_count > 0
            and norm_outcome in {"candidate_violation", "confirmed"}
        ):
            self.completed.add(mid)
            self.dismissed.discard(mid)
        elif (
            acknowledged
            and norm_outcome in {"falsified", "safe_dismissed"}
        ) or (
            new_attempts >= self.max_attempts_per_mission
            and norm_outcome not in {"candidate_violation", "confirmed"}
        ):
            # Retire dead/falsified or exhausted missions so high-priority noise never loops forever.
            if mid not in self.completed:
                self.dismissed.add(mid)
            if matched_entity and acknowledged and norm_outcome in {"falsified", "safe_dismissed"}:
                cnt = self.entity_failures.get(matched_entity, 0) + 1
                self.entity_failures[matched_entity] = cnt
                if entity_unreachable or cnt >= self.max_failures_per_entity:
                    self.dismiss_entity(matched_entity)

    def snapshot(self) -> dict[str, Any]:
        closed = self.completed | self.dismissed
        return {
            "attempts": dict(self.attempts),
            "axis_attempts": dict(self.axis_attempts),
            "completed": sorted(self.completed),
            "dismissed": sorted(self.dismissed),
            "dismissed_entities": sorted(self.dismissed_entities),
            "entity_failures": dict(self.entity_failures),
            "remaining": max(
                0,
                len(
                    [
                        m for m in self.missions
                        if str(m.get("mission_id") or "") not in closed
                        and (not self._entity_key(m) or self._entity_key(m) not in self.dismissed_entities)
                    ]
                ),
            ),
        }
