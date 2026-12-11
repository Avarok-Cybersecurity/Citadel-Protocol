"""ci/consumer_gate.py's pure parts; ci/consumer_gate_control.py proves the whole can fail."""
import tomllib
import unittest

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import consumer_gate as gate
import publish_plan
from toolchain_pin_gate import floating_uses

TARGET = "wasm32-unknown-unknown"


def config(listed, unsupported=()):
    return {TARGET: {"crate": listed, "unsupported": list(unsupported)}}


class ConsumerGate(unittest.TestCase):
    def test_a_project_names_the_exact_release_and_nothing_else(self):
        project = tomllib.loads(gate.manifest(gate.Consumer("ours", "0.15.0"), None, {}))
        self.assertEqual(project["dependencies"], {"ours": {"version": "=0.15.0", "default-features": True}})
        self.assertNotIn("patch", project)
        self.assertNotIn("rust-version", project["package"])

    def test_the_minimum_rust_features_and_patches_are_stated(self):
        consumer = gate.Consumer("ours", "0.15.0", False, ("std", "x"))
        project = tomllib.loads(gate.manifest(consumer, "1.88", {"ours": {"path": "/p"}}))
        self.assertEqual(project["package"]["rust-version"], "1.88")
        self.assertEqual(project["dependencies"]["ours"]["features"], ["std", "x"])
        self.assertEqual(project["patch"]["crates-io"]["ours"], {"path": "/p"})

    def test_yanked_and_pre_releases_are_not_what_a_consumer_gets(self):
        records = [
            {"vers": "0.9.0", "yanked": False},
            {"vers": "0.13.0", "yanked": False},
            {"vers": "0.14.0", "yanked": True},
            {"vers": "0.15.0-rc.1", "yanked": False},
        ]
        self.assertEqual(gate.latest(records), "0.13.0")
        self.assertIsNone(gate.latest([{"vers": "0.14.0", "yanked": True}]))

    def test_index_paths(self):
        self.assertEqual([gate.index_path(n) for n in ("a", "ab", "abc", "citadel_io")], ["1/a", "2/ab", "3/a/abc", "ci/ta/citadel_io"])

    def test_every_crate_is_built_natively(self):
        self.assertEqual([c.crate for c in gate.consumers({"b": "1.0.0", "a": "1.0.0"}, None, {})], ["a", "b"])

    def test_a_target_builds_its_list_and_a_crate_on_neither_list_is_refused(self):
        listed = [{"name": "a"}, {"name": "a", "default-features": False}]
        built = gate.consumers({"a": "1.0.0", "b": "1.0.0"}, TARGET, config(listed, ["b"]))
        self.assertEqual([(c.crate, c.default_features) for c in built], [("a", True), ("a", False)])
        with self.assertRaisesRegex(ValueError, r"neither listed nor unsupported \['b'\]"):
            gate.consumers({"a": "1.0.0", "b": "1.0.0"}, TARGET, config(listed))
        with self.assertRaisesRegex(ValueError, r"not our crates \['a'\]"):
            gate.consumers({"b": "1.0.0"}, TARGET, config(listed, ["b"]))

    def test_a_publish_run_again_takes_up_where_it_stopped(self):
        crates = {"done": "0.15.0", "left": "0.15.0", "new": "0.15.0", "yanked": "0.15.0"}
        records = {
            "done": [{"vers": "0.15.0", "yanked": False}],
            "left": [{"vers": "0.14.0", "yanked": True}],
            "new": None,
            "yanked": [{"vers": "0.15.0", "yanked": True}],
        }
        self.assertEqual(publish_plan.missing(crates, records), ["left", "new"])

    def test_only_this_gate_may_float_its_compiler(self):
        self.assertEqual(floating_uses("run: python3 ci/consumer_gate.py packaged --toolchain stable"), [])
        self.assertEqual(floating_uses("run: cargo x --toolchain stable"), ["--toolchain stable"])


if __name__ == "__main__":
    unittest.main()
