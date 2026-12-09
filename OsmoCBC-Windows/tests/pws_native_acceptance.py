"""Offline native negative-fixture acceptance gate; not a 3GPP data bridge."""
# SPDX-License-Identifier: AGPL-3.0-or-later
import argparse
from pathlib import Path
import sys
import unittest

PREFIX = "PWS_FIXTURE_V1"
EXPECTED = frozenset((label, str(size)) for label in (
    "rrc-short", "s1ap-request-short", "s1ap-response-short", "s1ap-cancel-short"
) for size in (0, 1))
LIMIT = 65536


def verify_report(raw):
    if not isinstance(raw, bytes) or len(raw) > LIMIT:
        raise ValueError("invalid fixture report size")
    found = set()
    for line in raw.decode("utf-8").splitlines():
        if not line.startswith(PREFIX):
            continue
        parts = line.split()
        if (len(parts) != 4 or parts[0] != PREFIX or
                tuple(parts[1:3]) not in EXPECTED or parts[3] != "rejected"):
            raise ValueError("invalid fixture verdict")
        key = tuple(parts[1:3])
        if key in found:
            raise ValueError("duplicate fixture verdict")
        found.add(key)
    if found != EXPECTED:
        raise ValueError("incomplete fixture report")
    return len(found)


def synthetic_report():
    return "\n".join("{} {} {} rejected".format(PREFIX, *key)
                     for key in sorted(EXPECTED)).encode("utf-8")


class ReportTests(unittest.TestCase):
    def test_complete(self):
        self.assertEqual(verify_report(synthetic_report()), 8)

    def test_missing(self):
        with self.assertRaises(ValueError):
            verify_report(synthetic_report().rsplit(b"\n", 1)[0])

    def test_duplicate(self):
        report = synthetic_report()
        with self.assertRaises(ValueError):
            verify_report(report + b"\n" + report.splitlines()[0])

    def test_unexpected_accept(self):
        with self.assertRaises(ValueError):
            verify_report(synthetic_report().replace(b"rejected", b"accepted", 1))

    def test_unknown_fixture(self):
        with self.assertRaises(ValueError):
            verify_report(synthetic_report() + b"\nPWS_FIXTURE_V1 unknown 0 rejected")

    def test_invalid_length(self):
        with self.assertRaises(ValueError):
            verify_report(synthetic_report() + b"\nPWS_FIXTURE_V1 rrc-short 2 rejected")

    def test_invalid_report(self):
        for raw in (b"", b"\xff", b"x" * (LIMIT + 1)):
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                verify_report(raw)

    def test_logger_diagnostics(self):
        self.assertEqual(verify_report(b"native log\n" + synthetic_report()), 8)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="fixed decoder test stdout")
    args = parser.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(ReportTests))
    if not result.wasSuccessful() or result.testsRun != 8:
        return 1
    if args.report is not None:
        try:
            with args.report.open("rb") as stream:
                count = verify_report(stream.read(LIMIT + 1))
        except (OSError, ValueError) as exc:
            print("Native fixture acceptance failed: {}".format(exc), file=sys.stderr)
            return 1
        print("Native fixture acceptance: {}/8 rejected".format(count))
    return 0


if __name__ == "__main__":
    sys.exit(main())
