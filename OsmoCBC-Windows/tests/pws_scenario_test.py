"""Deterministic failure scenarios for the synthetic PWS model only."""
# SPDX-License-Identifier: AGPL-3.0-or-later
from dataclasses import dataclass
import unittest

from pws_simulator import Event, SimulatedChain


@dataclass
class Attempt:
    event: Event
    deadline: int
    max_attempts: int
    attempts: int = 0
    status: str = "pending"


class Scenario:
    """Virtual time, bounded retries and observable partial state. No transport."""

    def __init__(self):
        self.chain = SimulatedChain()
        self.tick = 0
        self.operations = {}

    def enqueue(self, event, timeout=5, max_attempts=3):
        if type(timeout) is not int or timeout < 1:
            raise ValueError("positive virtual timeout required")
        if type(max_attempts) is not int or max_attempts < 1:
            raise ValueError("positive attempt limit required")
        event = Event.decode(event.encode())
        old = self.operations.get(event.event_id)
        if old is not None:
            if event.revision < old.event.revision:
                return "stale"
            if event.revision == old.event.revision:
                return "duplicate" if event == old.event else "conflict"
            if old.status == "pending":
                old.status = "superseded"
        self.operations[event.event_id] = Attempt(
            event, self.tick + timeout, max_attempts)
        return "queued"

    def advance(self):
        self.tick += 1
        for op in self.operations.values():
            if op.status != "pending":
                continue
            if self.tick > op.deadline:
                op.status = "timeout"
                continue
            op.attempts += 1
            result = self.chain.submit(op.event)
            if result in ("applied", "duplicate"):
                op.status = "confirmed"
            elif result in ("stale", "conflict"):
                op.status = result
            elif result != "unavailable":
                raise RuntimeError("unexpected synthetic result")
            elif self.tick == op.deadline:
                op.status = "timeout"
            elif op.attempts >= op.max_attempts:
                op.status = "exhausted"

    def consistent(self, event_id):
        states = [node.latest.get(event_id) for node in self.chain.nodes.values()]
        return states[0] is not None and all(state == states[0] for state in states)


class ScenarioTests(unittest.TestCase):
    def setUp(self):
        self.s = Scenario()
        self.event = Event("sim-alpha", 1, "publish", "[SIM] Example")

    def op(self):
        return self.s.operations["sim-alpha"]

    def test_confirmed_only_after_all_stages(self):
        self.s.chain.blocked.add("mock-ue")
        self.s.enqueue(self.event)
        self.s.advance()
        self.assertEqual(self.op().status, "pending")
        self.assertFalse(self.s.consistent("sim-alpha"))
        self.s.chain.blocked.clear()
        self.s.advance()
        self.assertEqual(self.op().status, "confirmed")
        self.assertEqual(self.op().attempts, 2)
        self.assertTrue(self.s.consistent("sim-alpha"))

    def test_attempt_limit(self):
        self.s.chain.blocked.add("mock-mme")
        self.s.enqueue(self.event, timeout=10, max_attempts=2)
        for _ in range(5):
            self.s.advance()
        self.assertEqual(self.op().status, "exhausted")
        self.assertEqual(self.op().attempts, 2)
        self.assertFalse(self.s.consistent("sim-alpha"))

    def test_deadline(self):
        self.s.chain.blocked.add("mock-cbc")
        self.s.enqueue(self.event, timeout=2, max_attempts=10)
        for _ in range(4):
            self.s.advance()
        self.assertEqual(self.op().status, "timeout")
        self.assertEqual(self.op().attempts, 2)
        self.assertEqual(self.s.chain.trace, [])

    def test_no_retry_after_timeout(self):
        self.s.chain.blocked.add("mock-enb")
        self.s.enqueue(self.event, timeout=1)
        self.s.advance()
        self.s.chain.blocked.clear()
        self.s.advance()
        self.assertEqual(self.op().status, "timeout")
        self.assertEqual(self.op().attempts, 1)
        self.assertEqual(self.s.chain.active, {})
        self.assertIn("sim-alpha", self.s.chain.nodes["mock-mme"].active)

    def test_success_on_final_tick(self):
        self.s.enqueue(self.event, timeout=1, max_attempts=1)
        self.s.advance()
        self.assertEqual(self.op().status, "confirmed")

    def test_duplicate_queue_does_not_extend_deadline(self):
        self.s.enqueue(self.event, timeout=2)
        original = self.op()
        self.assertEqual(self.s.enqueue(self.event, timeout=99), "duplicate")
        self.assertIs(self.op(), original)
        self.assertEqual(self.op().deadline, 2)

    def test_conflict_before_delivery(self):
        self.s.enqueue(self.event)
        conflicting = Event("sim-alpha", 1, "publish", "[SIM] Different")
        self.assertEqual(self.s.enqueue(conflicting), "conflict")
        self.assertEqual(self.op().event, self.event)

    def test_supersede_pending_revision(self):
        self.s.enqueue(self.event)
        old = self.op()
        self.s.chain.blocked.add("mock-enb")
        self.s.advance()
        newer = Event("sim-alpha", 2, "publish", "[SIM] Revised")
        self.s.enqueue(newer)
        self.assertEqual(old.status, "superseded")
        self.s.chain.blocked.clear()
        self.s.advance()
        self.assertEqual(self.op().status, "confirmed")
        self.assertEqual(self.s.enqueue(self.event), "stale")
        self.assertTrue(self.s.consistent("sim-alpha"))

    def test_cancel_supersedes_pending_publish(self):
        self.s.enqueue(self.event)
        self.s.chain.blocked.add("mock-ue")
        self.s.advance()
        self.s.enqueue(Event("sim-alpha", 2, "cancel"))
        self.s.chain.blocked.clear()
        self.s.advance()
        self.assertEqual(self.op().status, "confirmed")
        self.assertTrue(all(not node.active for node in self.s.chain.nodes.values()))

    def test_independent_attempt_budgets(self):
        self.s.chain.blocked.add("mock-mme")
        self.s.enqueue(self.event, max_attempts=1)
        self.s.enqueue(Event("sim-beta", 1, "publish", "[SIM] Beta"), max_attempts=3)
        self.s.advance()
        self.assertEqual(self.op().status, "exhausted")
        self.s.chain.blocked.clear()
        self.s.advance()
        self.assertEqual(self.s.operations["sim-beta"].status, "confirmed")
        self.assertEqual(self.s.chain.active, {"sim-beta": "[SIM] Beta"})

    def test_terminal_success_not_repeated(self):
        self.s.enqueue(self.event)
        for _ in range(5):
            self.s.advance()
        self.assertEqual(self.op().attempts, 1)
        self.assertEqual(len(self.s.chain.trace), 4)

    def test_invalid_budget(self):
        for timeout, attempts in ((0, 3), (3, 0), (True, 3), (3, 1.5)):
            with self.subTest(timeout=timeout, attempts=attempts), self.assertRaises(ValueError):
                self.s.enqueue(self.event, timeout, attempts)
        self.assertEqual(self.s.operations, {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
