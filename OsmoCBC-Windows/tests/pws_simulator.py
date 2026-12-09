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

    def encode(self):
        # Private simulation format only; never an LTE PDU.
        return json.dumps(self.__dict__, ensure_ascii=False).encode("utf-8")

    @classmethod
    def decode(cls, raw):
        if not isinstance(raw, bytes) or len(raw) > 4096:
            raise ValueError("invalid simulation frame")
        data = json.loads(raw)
        if not isinstance(data, dict) or set(data) != {"event_id", "revision", "action", "text"}:
            raise ValueError("invalid simulation fields")
        return cls(**data)


class SimulatedChain:
    """No sockets, hardware, real protocol PDUs, or external recipients."""
    def __init__(self):
        self.latest = {}
        self.active = {}
        self.trace = []

    def submit(self, event):
        event = Event.decode(event.encode())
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
        for stage in ("mock-cbc", "mock-mme", "mock-enb", "mock-ue"):
            self.trace.append((stage, event.event_id, event.revision, event.action))
        return "applied"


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


if __name__ == "__main__":
    unittest.main(verbosity=2)
