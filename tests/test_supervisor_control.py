from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sf.orchestrator.supervisor import SupervisorControl


class SupervisorControlTests(unittest.TestCase):
    def test_commands_are_ordered_and_status_is_atomic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            control = SupervisorControl(Path(td))
            control.publish("pause")
            control.publish("steer", text="Inspect the queue consumer")
            self.assertEqual([e["command"] for e in control.poll()], ["pause", "steer"])
            self.assertEqual(control.poll(), [])
            control.write_status(state="PAUSED", run_id="run-1", detail="manual")
            self.assertEqual(control.read_status()["state"], "PAUSED")


if __name__ == "__main__":
    unittest.main()
