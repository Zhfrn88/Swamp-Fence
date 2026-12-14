"""SQLite-backed Program Knowledge Graph (PKG) store with fast primary-source queries."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from ..contracts.v2 import (
    PKGComponent,
    PKGDocument,
    PKGEdge,
    PKGGuardPredicate,
    PKGStateAccess,
    PKGStateEntity,
    PKGSymbol,
)
from .state_mapper import EffectiveEntityAccess


class PKGGraphStore:
    """Embedded ACID graph database storing symbols, state entities, edges, and effective accesses."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS pkg_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pkg_components (
                    component_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    trust_level TEXT NOT NULL,
                    files_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pkg_symbols (
                    symbol_id TEXT PRIMARY KEY,
                    component_id TEXT NOT NULL,
                    language TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    file TEXT NOT NULL,
                    line_start INTEGER NOT NULL,
                    line_end INTEGER NOT NULL,
                    is_entrypoint INTEGER NOT NULL DEFAULT 0,
                    entrypoint_protocol TEXT NOT NULL DEFAULT '',
                    entrypoint_route TEXT NOT NULL DEFAULT '',
                    default_auth TEXT NOT NULL DEFAULT 'unknown',
                    guards_json TEXT NOT NULL,
                    input_sources_json TEXT NOT NULL,
                    state_accesses_json TEXT NOT NULL,
                    calls_json TEXT NOT NULL,
                    doc_annotations_json TEXT NOT NULL,
                    code TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pkg_state_entities (
                    entity_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    identifier TEXT NOT NULL,
                    sensitivity TEXT NOT NULL,
                    lifecycle_states_json TEXT NOT NULL,
                    readers_json TEXT NOT NULL,
                    writers_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pkg_edges (
                    src TEXT NOT NULL,
                    dst TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    file TEXT NOT NULL,
                    line INTEGER NOT NULL,
                    PRIMARY KEY (src, dst, relation, line)
                );
                CREATE TABLE IF NOT EXISTS pkg_effective_accesses (
                    root_symbol_id TEXT NOT NULL,
                    component_id TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    operations_json TEXT NOT NULL,
                    chain_json TEXT NOT NULL,
                    guards_json TEXT NOT NULL,
                    guard_cats_json TEXT NOT NULL,
                    transitions_json TEXT NOT NULL,
                    PRIMARY KEY (root_symbol_id, entity_id)
                );
                CREATE INDEX IF NOT EXISTS idx_edges_src ON pkg_edges(src, relation);
                CREATE INDEX IF NOT EXISTS idx_edges_dst ON pkg_edges(dst, relation);
                CREATE INDEX IF NOT EXISTS idx_eff_entity ON pkg_effective_accesses(entity_id);
                CREATE INDEX IF NOT EXISTS idx_sym_file ON pkg_symbols(file);
                """
            )

    def save_document(
        self,
        doc: PKGDocument,
        effective_accesses: list[EffectiveEntityAccess],
    ) -> None:
        """Atomically persist a complete PKGDocument and its inter-procedural effective accesses."""
        with self._connect() as conn:
            for tbl in (
                "pkg_meta",
                "pkg_components",
                "pkg_symbols",
                "pkg_state_entities",
                "pkg_edges",
                "pkg_effective_accesses",
            ):
                conn.execute(f"DELETE FROM {tbl}")

            meta_pairs = [
                ("pkg_id", doc.pkg_id),
                ("target_id", doc.target_id),
                ("provenance_hash", doc.provenance_hash),
                ("adapter_name", doc.adapter_name),
                ("detected_stacks", json.dumps(doc.detected_stacks)),
                ("dependencies", json.dumps(doc.dependencies)),
            ]
            conn.executemany("INSERT INTO pkg_meta(key, value) VALUES (?, ?)", meta_pairs)

            conn.executemany(
                "INSERT INTO pkg_components VALUES (?, ?, ?, ?)",
                [
                    (c.component_id, c.kind, c.trust_level, json.dumps(c.files))
                    for c in doc.components
                ],
            )

            conn.executemany(
                """
                INSERT INTO pkg_symbols VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                [
                    (
                        s.symbol_id,
                        s.component_id,
                        s.language,
                        s.kind,
                        s.file,
                        s.line_start,
                        s.line_end,
                        1 if s.is_entrypoint else 0,
                        s.entrypoint_protocol,
                        s.entrypoint_route,
                        s.default_auth,
                        json.dumps([g.to_dict() for g in s.guards]),
                        json.dumps(s.input_sources),
                        json.dumps([a.to_dict() for a in s.state_accesses]),
                        json.dumps(s.calls),
                        json.dumps(s.doc_annotations),
                        s.code,
                    )
                    for s in doc.symbols.values()
                ],
            )

            conn.executemany(
                "INSERT INTO pkg_state_entities VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        e.entity_id,
                        e.kind,
                        e.identifier,
                        e.sensitivity,
                        json.dumps(e.lifecycle_states),
                        json.dumps(e.readers),
                        json.dumps(e.writers),
                    )
                    for e in doc.state_entities.values()
                ],
            )

            conn.executemany(
                "INSERT OR IGNORE INTO pkg_edges VALUES (?, ?, ?, ?, ?)",
                [(e.src, e.dst, e.relation, e.file, e.line) for e in doc.edges],
            )

            conn.executemany(
                "INSERT OR REPLACE INTO pkg_effective_accesses VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        ea.root_symbol_id,
                        ea.component_id,
                        ea.entity_id,
                        json.dumps(ea.operations),
                        json.dumps(ea.shortest_call_chain),
                        json.dumps([g.to_dict() for g in ea.effective_guards]),
                        json.dumps(sorted(ea.guard_categories_present)),
                        json.dumps([list(t) for t in ea.lifecycle_transitions]),
                    )
                    for ea in effective_accesses
                ],
            )

    def metadata(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM pkg_meta").fetchall()
        out = {str(r["key"]): str(r["value"]) for r in rows}
        for json_key in ("detected_stacks", "dependencies"):
            if json_key in out:
                out[json_key] = json.loads(out[json_key])
        return out

    @staticmethod
    def _row_to_symbol(row: sqlite3.Row) -> PKGSymbol:
        return PKGSymbol(
            symbol_id=str(row["symbol_id"]),
            component_id=str(row["component_id"]),
            language=str(row["language"]),
            kind=str(row["kind"]),
            file=str(row["file"]),
            line_start=int(row["line_start"]),
            line_end=int(row["line_end"]),
            is_entrypoint=bool(row["is_entrypoint"]),
            entrypoint_protocol=str(row["entrypoint_protocol"]),
            entrypoint_route=str(row["entrypoint_route"]),
            default_auth=str(row["default_auth"]),
            guards=[PKGGuardPredicate(**g) for g in json.loads(str(row["guards_json"]))],
            input_sources=json.loads(str(row["input_sources_json"])),
            state_accesses=[PKGStateAccess(**a) for a in json.loads(str(row["state_accesses_json"]))],
            calls=json.loads(str(row["calls_json"])),
            doc_annotations=json.loads(str(row["doc_annotations_json"])),
            code=str(row["code"]),
        )

    def get_symbol(self, symbol_id: str) -> PKGSymbol | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM pkg_symbols WHERE symbol_id = ?", (symbol_id,)).fetchone()
        return self._row_to_symbol(row) if row is not None else None

    def symbol_exists_at(self, symbol_id: str, file_hint: str | None = None) -> bool:
        sym = self.get_symbol(symbol_id)
        if sym is None:
            return False
        if file_hint:
            norm = file_hint.replace("\\", "/").lstrip("/")
            if not sym.file.replace("\\", "/").endswith(norm):
                return False
        return True

    def get_callers(self, symbol_id: str) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT src FROM pkg_edges WHERE dst = ? AND relation = 'CALLS' ORDER BY src",
                (symbol_id,),
            ).fetchall()
        return [str(r["src"]) for r in rows]

    def get_callees(self, symbol_id: str) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT dst FROM pkg_edges WHERE src = ? AND relation = 'CALLS' ORDER BY dst",
                (symbol_id,),
            ).fetchall()
        return [str(r["dst"]) for r in rows]

    def get_dominating_middlewares(self, symbol_id: str) -> list[PKGSymbol]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT s.* FROM pkg_edges e
                JOIN pkg_symbols s ON s.symbol_id = e.dst
                WHERE e.src = ? AND e.relation = 'DOMINATED_BY_MIDDLEWARE'
                ORDER BY s.symbol_id
                """,
                (symbol_id,),
            ).fetchall()
        return [self._row_to_symbol(r) for r in rows]

    def get_component(self, component_id: str) -> PKGComponent | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM pkg_components WHERE component_id = ?",
                (component_id,),
            ).fetchone()
        if row is None:
            return None
        return PKGComponent(
            component_id=str(row["component_id"]),
            kind=str(row["kind"]),
            trust_level=str(row["trust_level"]),
            files=json.loads(str(row["files_json"])),
        )

    def list_entrypoints(self) -> list[PKGSymbol]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM pkg_symbols WHERE is_entrypoint = 1 ORDER BY symbol_id"
            ).fetchall()
        return [self._row_to_symbol(r) for r in rows]

    def list_state_entities(self) -> list[PKGStateEntity]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM pkg_state_entities ORDER BY entity_id").fetchall()
        return [
            PKGStateEntity(
                entity_id=str(r["entity_id"]),
                kind=str(r["kind"]),
                identifier=str(r["identifier"]),
                sensitivity=str(r["sensitivity"]),
                lifecycle_states=json.loads(str(r["lifecycle_states_json"])),
                readers=json.loads(str(r["readers_json"])),
                writers=json.loads(str(r["writers_json"])),
            )
            for r in rows
        ]

    def get_effective_accesses(self, entity_id: str | None = None) -> list[EffectiveEntityAccess]:
        query = "SELECT * FROM pkg_effective_accesses"
        params: tuple[Any, ...] = ()
        if entity_id:
            query += " WHERE entity_id = ?"
            params = (entity_id,)
        query += " ORDER BY entity_id, root_symbol_id"

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()

        out: list[EffectiveEntityAccess] = []
        for r in rows:
            transitions_raw = json.loads(str(r["transitions_json"]))
            out.append(
                EffectiveEntityAccess(
                    root_symbol_id=str(r["root_symbol_id"]),
                    component_id=str(r["component_id"]),
                    entity_id=str(r["entity_id"]),
                    operations=json.loads(str(r["operations_json"])),
                    shortest_call_chain=json.loads(str(r["chain_json"])),
                    effective_guards=[PKGGuardPredicate(**g) for g in json.loads(str(r["guards_json"]))],
                    guard_categories_present=frozenset(json.loads(str(r["guard_cats_json"]))),
                    lifecycle_transitions=[(t[0], t[1]) for t in transitions_raw],
                )
            )
        return out

    def get_cross_component_flows(self) -> list[dict[str, Any]]:
        """Return every `External Writer Entrypoint -> StateEntity -> Internal Reconciler/Worker` flow."""
        with self._connect() as conn:
            ind_edges = conn.execute(
                "SELECT src AS entity_id, dst AS consumer_symbol FROM pkg_edges WHERE relation = 'INDIRECT_DATAFLOW_TO'"
            ).fetchall()

        flows: list[dict[str, Any]] = []
        for edge in ind_edges:
            ent_id = str(edge["entity_id"])
            consumer_id = str(edge["consumer_symbol"])
            consumer_sym = self.get_symbol(consumer_id)
            if consumer_sym is None:
                continue
            accesses = self.get_effective_accesses(ent_id)
            for acc in accesses:
                if acc.root_symbol_id == consumer_id:
                    continue
                if any(op in ("INSERT", "UPDATE", "DELETE", "TRANSITION") for op in acc.operations):
                    flows.append(
                        {
                            "producer_entrypoint": acc.root_symbol_id,
                            "producer_component": acc.component_id,
                            "producer_guard_categories": sorted(acc.guard_categories_present),
                            "producer_call_chain": acc.shortest_call_chain,
                            "state_entity_id": ent_id,
                            "consumer_reconciler": consumer_id,
                            "consumer_component": consumer_sym.component_id,
                            "consumer_file": consumer_sym.file,
                            "consumer_line": consumer_sym.line_start,
                        }
                    )
        return flows
