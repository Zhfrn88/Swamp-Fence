"""Tests for zero-token multi-hop chain synthesis and balanced per-axis novelty mission quotas."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from sf.novelty.chain_synthesizer import synthesize_multi_hop_chains
from sf.novelty.engine import derive_novelty_missions


class MultiHopChainSynthesizerTests(unittest.TestCase):
    def test_synthesizes_3hop_state_relay_to_high_threat_sink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "entry.php").write_text(
                "<?php\nfunction ajax_write() {\n  do_action('demo_after_write', $_POST['cfg']);\n  update_option('demo_pending_cfg', $_POST['cfg']);\n}\n",
                encoding="utf-8",
            )
            (root / "helper.php").write_text(
                "<?php\nfunction helper_store() {\n  update_option('demo_pending_cfg', 'x');\n}\n",
                encoding="utf-8",
            )
            (root / "worker.php").write_text(
                "<?php\nfunction worker_apply() {\n  $v = get_option('demo_pending_cfg');\n  update_option($v, '1');\n}\n",
                encoding="utf-8",
            )
            entry = SimpleNamespace(
                symbol_id="ajax_write",
                file="entry.php",
                line_start=2,
                is_entrypoint=True,
                entrypoint_route="wp_ajax_nopriv_demo_write",
                default_auth="unauthenticated",
                guards=(),
                calls=("helper_store",),
                state_accesses=(),
                code="do_action('demo_after_write', $_POST['cfg']);",
            )
            helper = SimpleNamespace(
                symbol_id="helper_store",
                file="helper.php",
                line_start=2,
                is_entrypoint=False,
                entrypoint_route="",
                default_auth="unknown",
                guards=(),
                calls=(),
                state_accesses=(
                    SimpleNamespace(entity_kind="kv_or_option", entity_identifier="demo_pending_cfg", operation="UPDATE"),
                ),
                code="update_option('demo_pending_cfg', $_POST['cfg']);",
            )
            worker = SimpleNamespace(
                symbol_id="worker_apply",
                file="worker.php",
                line_start=2,
                is_entrypoint=True,
                entrypoint_route="demo_cron_apply",
                default_auth="administrator",
                guards=(),
                calls=(),
                state_accesses=(
                    SimpleNamespace(entity_kind="kv_or_option", entity_identifier="demo_pending_cfg", operation="READ"),
                ),
                code="$v = get_option('demo_pending_cfg'); update_option($v, '1');",
            )
            pkg = SimpleNamespace(symbols={s.symbol_id: s for s in (entry, helper, worker)}, state_entities={})
            chains = synthesize_multi_hop_chains(pkg, source_dir=root, max_hops=4)
            relay_chains = [c for c in chains if c["sink_symbol"] == "worker_apply" and c["hop_count"] == 3]
            self.assertTrue(relay_chains, f"Expected 3-hop chain, got: {chains}")
            self.assertIn("kv_or_option:demo_pending_cfg", relay_chains[0]["shared_entities"])
            self.assertIn("DYNAMIC_OPTION_KEY", relay_chains[0]["weakness_flags"])
            self.assertTrue(relay_chains[0]["code_excerpts"])

    def test_novelty_missions_preserve_per_axis_quotas(self) -> None:
        symbols = {
            "s1": SimpleNamespace(symbol_id="s1", file="a.php", line_start=1, entrypoint_route="r1", default_auth="unauthenticated"),
        }
        pkg = SimpleNamespace(symbols=symbols, state_entities={})
        many_peer_invs = [
            SimpleNamespace(
                invariant_id=f"INV-PEER-{i}",
                protected_entity_id=f"ent:{i}",
                deviating_symbols=[{"symbol_id": "s1", "file": "a.php", "line": i}],
            )
            for i in range(40)
        ]
        chains = [
            {
                "chain_id": "CHAIN-01",
                "hop_count": 3,
                "entry_auth": "unauthenticated",
                "entry_symbol": "s1",
                "entry_route": "r1",
                "sink_class": "arbitrary_option_write",
                "sink_function": "update_option",
                "sink_file": "b.php",
                "sink_line": 9,
                "shared_entities": ["kv_or_option:x"],
                "weakness_flags": ["DYNAMIC_OPTION_KEY"],
                "hops": [{"symbol_id": "s1", "file": "a.php", "line": 1, "edge_kind": "ENTRY"}],
                "priority": 115.0,
            }
        ]
        leads = [
            {"lead_id": "LEAD-DYN-1", "kind": "dynamic_dispatch", "statement": "Dynamic method", "evidence": "a.php:5", "callback": "s1"}
        ]
        missions = derive_novelty_missions(pkg, many_peer_invs, attack_leads=leads, multi_hop_chains=chains, limit=12)
        axes = {m["axis"] for m in missions}
        self.assertIn("multi_hop_chain", axes)
        self.assertIn("dynamic_boundary_reconstruction", axes)
        self.assertIn("peer_guard_asymmetry", axes)
        self.assertEqual(missions[0]["axis"], "multi_hop_chain")


if __name__ == "__main__":
    unittest.main()
