"""In-memory PWS lifecycle model. Not a 3GPP protocol implementation."""
# SPDX-License-Identifier: AGPL-3.0-or-later
import json
from dataclasses import dataclass
import unittest


@dataclass(frozen=True)
class Event:
    event_id: str
    revision: int
    action: str
    text: str = ""

    def __post_init__(self):
        if (not isinstance(self.event_id, str) or not self.event_id.startswith("sim-")
                or not 4 < len(self.event_id) <= 64):
            raise ValueError("synthetic event identifier required")
        if type(self.revision) is not int or self.revision < 1:
            raise ValueError("invalid revision")
        if self.action not in ("publish", "cancel") or not isinstance(self.text, str):
            raise ValueError("invalid action or text")
        if self.action == "publish" and not (self.text.startswith("[SIM] ") and 6 < len(self.text) <= 256):
            raise ValueError("synthetic text required")
        if self.action == "cancel" and self.text:
            raise ValueError("cancel must have empty text")
        try:
            self.event_id.encode("utf-8")
            self.text.encode("utf-8")
        except UnicodeError as exc:
            raise ValueError("invalid Unicode in simulation event") from exc

    def encode(self):
        # Private simulation format only; never an LTE PDU.
        return json.dumps(self.__dict__, ensure_ascii=False).encode("utf-8")

    @classmethod
    def decode(cls, raw):
        if not isinstance(raw, bytes) or len(raw) > 4096:
            raise ValueError("invalid simulation frame")
        def unique_fields(pairs):
            fields = {}
            for key, value in pairs:
                if key in fields:
                    raise ValueError("duplicate simulation field")
                fields[key] = value
            return fields

        def reject_constant(value):
            raise ValueError("nonfinite JSON value")

        try:
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields,
                              parse_constant=reject_constant)
        except RecursionError as exc:
            raise ValueError("simulation frame too deeply nested") from exc
        if not isinstance(data, dict) or set(data) != {"event_id", "revision", "action", "text"}:
            raise ValueError("invalid simulation fields")
        return cls(**data)


class MockNode:
    """One independent state store in a synthetic, in-memory pipeline."""
    def __init__(self):
        self.latest = {}
        self.active = {}

    def receive(self, raw):
        event = Event.decode(raw)
        previous = self.latest.get(event.event_id)
        if previous is not None:
            if event.revision < previous.revision:
                return "stale"
            if event.revision == previous.revision:
                return "duplicate" if event == previous else "conflict"
        self.latest[event.event_id] = event
        if event.action == "cancel":
            self.active.pop(event.event_id, None)
        else:
            self.active[event.event_id] = event.text
        return "applied"


class SimulatedChain:
    """In-memory stages only; no sockets, hardware, real PDUs or recipients."""
    STAGES = ("mock-cbc", "mock-mme", "mock-enb", "mock-ue")

    def __init__(self):
        self.nodes = {stage: MockNode() for stage in self.STAGES}
        self.latest = self.nodes["mock-cbc"].latest
        self.active = self.nodes["mock-ue"].active
        self.blocked = set()
        self.trace = []

    def submit(self, event):
        raw = event.encode()
        changed = False
        for stage, node in self.nodes.items():
            if stage in self.blocked:
                return "unavailable"
            status = node.receive(raw)
            if status in ("stale", "conflict"):
                return status
            if status == "applied":
                changed = True
                self.trace.append((stage, event.event_id, event.revision, event.action))
            # A duplicate at an earlier node can still be new at a later node.
        return "applied" if changed else "duplicate"


class SimulatorTests(unittest.TestCase):
    def setUp(self):
        self.chain = SimulatedChain()
        self.event = Event("sim-alpha", 1, "publish", "[SIM] Example")

    def test_roundtrip_unicode(self):
        event = Event("sim-alpha", 1, "publish", "[SIM] \u041f\u0440\u0438\u0432\u0435\u0442")
        self.assertEqual(Event.decode(event.encode()), event)

    def test_publish_trace(self):
        self.assertEqual(self.chain.submit(self.event), "applied")
        self.assertEqual(self.chain.active, {"sim-alpha": "[SIM] Example"})
        self.assertEqual([x[0] for x in self.chain.trace],
                         ["mock-cbc", "mock-mme", "mock-enb", "mock-ue"])

    def test_duplicate(self):
        self.chain.submit(self.event)
        self.assertEqual(self.chain.submit(self.event), "duplicate")
        self.assertEqual(len(self.chain.trace), 4)

    def test_conflicting_revision(self):
        self.chain.submit(self.event)
        other = Event("sim-alpha", 1, "publish", "[SIM] Other")
        self.assertEqual(self.chain.submit(other), "conflict")
        self.assertEqual(self.chain.active["sim-alpha"], self.event.text)

    def test_replace(self):
        self.chain.submit(self.event)
        self.assertEqual(self.chain.submit(Event("sim-alpha", 2, "publish", "[SIM] New")), "applied")
        self.assertEqual(self.chain.active["sim-alpha"], "[SIM] New")
        self.assertEqual(self.chain.submit(self.event), "stale")

    def test_cancel_and_stale_replay(self):
        self.chain.submit(self.event)
        cancel = Event("sim-alpha", 2, "cancel")
        self.assertEqual(self.chain.submit(cancel), "applied")
        self.assertEqual(self.chain.submit(cancel), "duplicate")
        self.assertEqual(self.chain.submit(self.event), "stale")
        self.assertEqual(self.chain.active, {})

    def test_cancel_before_publish(self):
        self.chain.submit(Event("sim-alpha", 2, "cancel"))
        self.assertEqual(self.chain.submit(self.event), "stale")
        self.assertEqual(self.chain.active, {})

    def test_independent_events(self):
        self.chain.submit(self.event)
        self.chain.submit(Event("sim-beta", 1, "publish", "[SIM] Beta"))
        self.chain.submit(Event("sim-alpha", 2, "cancel"))
        self.assertEqual(self.chain.active, {"sim-beta": "[SIM] Beta"})

    def test_invalid_input(self):
        for args in [("real", 1, "publish", "[SIM] X"),
                     ("sim-alpha", True, "publish", "[SIM] X"),
                     ("sim-alpha", 0, "publish", "[SIM] X"),
                     ("sim-alpha", 1, "publish", "Unmarked"),
                     ("sim-alpha", 1, "cancel", "[SIM] X"),
                     ("sim-alpha", 1, "unknown", "")]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                Event(*args)

    def test_invalid_frames(self):
        for raw in (b"{", b"[]", b"{}", b"x" * 4097, b"\xff"):
            with self.subTest(raw=raw[:12]), self.assertRaises(ValueError):
                Event.decode(raw)


    def test_unavailable_mme_and_retry(self):
        self.chain.blocked.add("mock-mme")
        self.assertEqual(self.chain.submit(self.event), "unavailable")
        self.assertIn("sim-alpha", self.chain.nodes["mock-cbc"].active)
        self.assertEqual(self.chain.nodes["mock-mme"].active, {})
        self.assertEqual(self.chain.active, {})
        self.assertEqual(len(self.chain.trace), 1)
        self.chain.blocked.clear()
        self.assertEqual(self.chain.submit(self.event), "applied")
        self.assertEqual(len(self.chain.trace), 4)
        self.assertTrue(all(node.active == self.chain.active for node in self.chain.nodes.values()))

    def test_unavailable_ue_and_retry(self):
        self.chain.blocked.add("mock-ue")
        self.assertEqual(self.chain.submit(self.event), "unavailable")
        self.assertIn("sim-alpha", self.chain.nodes["mock-enb"].active)
        self.assertEqual(self.chain.active, {})
        self.chain.blocked.clear()
        self.assertEqual(self.chain.submit(self.event), "applied")
        self.assertEqual(self.chain.active["sim-alpha"], self.event.text)
        self.assertEqual(self.chain.submit(self.event), "duplicate")
        self.assertEqual(len(self.chain.trace), 4)

    def test_cancel_interrupted_then_retried(self):
        self.chain.submit(self.event)
        self.chain.blocked.add("mock-enb")
        cancel = Event("sim-alpha", 2, "cancel")
        self.assertEqual(self.chain.submit(cancel), "unavailable")
        self.assertEqual(self.chain.nodes["mock-mme"].active, {})
        self.assertIn("sim-alpha", self.chain.active)
        self.chain.blocked.clear()
        self.assertEqual(self.chain.submit(cancel), "applied")
        self.assertTrue(all(not node.active for node in self.chain.nodes.values()))
        self.assertEqual(self.chain.submit(self.event), "stale")

    def test_new_revision_supersedes_interrupted_event(self):
        self.chain.blocked.add("mock-mme")
        self.assertEqual(self.chain.submit(self.event), "unavailable")
        self.chain.blocked.clear()
        newer = Event("sim-alpha", 2, "publish", "[SIM] Revised")
        self.assertEqual(self.chain.submit(newer), "applied")
        self.assertEqual(self.chain.submit(self.event), "stale")
        self.assertTrue(all(node.latest["sim-alpha"] == newer for node in self.chain.nodes.values()))

    def test_corrupted_frame_does_not_change_node(self):
        node = self.chain.nodes["mock-mme"]
        self.assertEqual(node.receive(self.event.encode()), "applied")
        with self.assertRaises(ValueError):
            node.receive(b"{")
        self.assertEqual(node.latest, {"sim-alpha": self.event})
        self.assertEqual(node.active, {"sim-alpha": self.event.text})

    def test_nodes_do_not_share_state(self):
        self.chain.submit(self.event)
        nodes = list(self.chain.nodes.values())
        self.assertEqual(len({id(node.active) for node in nodes}), 4)
        self.assertEqual(len({id(node.latest) for node in nodes}), 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
