"""Negative input and state isolation tests for private simulation JSON."""
# SPDX-License-Identifier: AGPL-3.0-or-later
import json
import random
import unittest

from pws_simulator import Event, MockNode, SimulatedChain


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.event = Event("sim-example", 1, "publish", "[SIM] Example")
        self.raw = self.event.encode()

    def frame(self, **changes):
        data = dict(self.event.__dict__)
        data.update(changes)
        return json.dumps(data).encode("utf-8")

    def test_duplicate_keys(self):
        for key in self.event.__dict__:
            with self.subTest(key=key), self.assertRaises(ValueError):
                Event.decode(self.raw[:-1] + b', ' + json.dumps(key).encode() + b': null}')

    def test_nonfinite_values(self):
        for token in (b"NaN", b"Infinity", b"-Infinity"):
            with self.subTest(token=token), self.assertRaises(ValueError):
                Event.decode(self.raw.replace(b'"revision": 1', b'"revision": ' + token))

    def test_non_utf8_encodings(self):
        text = self.raw.decode()
        for encoding in ("utf-16", "utf-32", "utf-8-sig"):
            with self.subTest(encoding=encoding), self.assertRaises(ValueError):
                Event.decode(text.encode(encoding))

    def test_unpaired_surrogates(self):
        for changes in ({"text": "[SIM] \ud800"}, {"event_id": "sim-\udfff"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                Event.decode(self.frame(**changes))

    def test_excessive_nesting(self):
        with self.assertRaises(ValueError):
            Event.decode(b"[" * 1500 + b"]" * 1500)

    def test_wrong_field_types(self):
        for changes in ({"event_id": []}, {"revision": False}, {"revision": 1.0},
                        {"action": {}}, {"text": None}, {"text": []}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                Event.decode(self.frame(**changes))

    def test_unknown_and_missing_fields(self):
        with self.assertRaises(ValueError):
            Event.decode(self.frame(extra=1))
        for key in self.event.__dict__:
            data = dict(self.event.__dict__)
            del data[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                Event.decode(json.dumps(data).encode())

    def test_text_length_boundary(self):
        for count in (1, 250):
            text = "[SIM] " + "x" * count
            self.assertEqual(Event.decode(self.frame(text=text)).text, text)
        for text in ("[SIM] ", "[SIM] " + "x" * 251):
            with self.subTest(length=len(text)), self.assertRaises(ValueError):
                Event.decode(self.frame(text=text))

    def test_id_length_boundary(self):
        for count in (1, 60):
            name = "sim-" + "x" * count
            self.assertEqual(Event.decode(self.frame(event_id=name)).event_id, name)
        for name in ("sim-", "sim-" + "x" * 61):
            with self.subTest(length=len(name)), self.assertRaises(ValueError):
                Event.decode(self.frame(event_id=name))

    def test_all_truncated_frames(self):
        for length in range(len(self.raw)):
            with self.subTest(length=length), self.assertRaises(ValueError):
                Event.decode(self.raw[:length])

    def test_trailing_garbage(self):
        for suffix in (b"{}", b"\0", b"\xff", b"null"):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                Event.decode(self.raw + suffix)

    def test_seeded_invalid_input_preserves_state(self):
        rng = random.Random(2026)
        node = MockNode()
        node.receive(self.raw)
        for i in range(128):
            payload = b"\xff" + bytes(rng.randrange(256) for _ in range(rng.randrange(64)))
            with self.subTest(case=i), self.assertRaises(ValueError):
                node.receive(payload)
        self.assertEqual(node.latest, {self.event.event_id: self.event})
        self.assertEqual(node.active, {self.event.event_id: self.event.text})

    def test_separate_instances_are_isolated(self):
        first, second = SimulatedChain(), SimulatedChain()
        first.submit(self.event)
        self.assertEqual(second.active, {})
        self.assertEqual(second.latest, {})
        self.assertEqual(second.trace, [])
        self.assertFalse(second.blocked)

    def test_unicode_scalar_roundtrip(self):
        event = Event("sim-example", 2, "publish", "[SIM] \U0001f642 \u041f\u0440\u0438\u0432\u0435\u0442")
        self.assertEqual(Event.decode(event.encode()), event)


if __name__ == "__main__":
    unittest.main(verbosity=2)
