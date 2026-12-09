"""Run simulation-only tests with a Python audit guard and optional summary."""
# SPDX-License-Identifier: AGPL-3.0-or-later
import argparse
import sys
import unittest

# Defense in depth, not an OS sandbox. Applies only to this test process.
DENIED_EVENTS = {"subprocess.Popen", "os.system", "os.exec", "os.spawn",
                 "os.posix_spawn", "os.fork", "os.forkpty", "ctypes.dlopen",
                 "ctypes.dlsym"}


def deny_external_io(event, args):
    if event.startswith("socket.") or event in DENIED_EVENTS:
        raise PermissionError("simulation-only audit guard blocked " + event)


class GuardTests(unittest.TestCase):
    def test_network_audit_event_blocked(self):
        with self.assertRaises(PermissionError):
            sys.audit("socket.__new__", None, 2, 1, 0)

    def test_process_audit_event_blocked(self):
        with self.assertRaises(PermissionError):
            sys.audit("subprocess.Popen", None, None, None, None)

    def test_native_library_audit_event_blocked(self):
        with self.assertRaises(PermissionError):
            sys.audit("ctypes.dlopen", None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", help="optional Markdown report file")
    args = parser.parse_args()
    sys.addaudithook(deny_external_io)
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromNames(
        ["pws_simulator", "pws_scenario_test", "pws_validation_test"])
    suite.addTests(loader.loadTestsFromTestCase(GuardTests))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as report:
            report.write("\n## Offline Python regression\n\n")
            report.write("| Metric | Count |\n|---|---:|\n")
            for label, count in (("Run", result.testsRun),
                                 ("Failures", len(result.failures)),
                                 ("Errors", len(result.errors)),
                                 ("Skipped", len(result.skipped))):
                report.write("| {} | {} |\n".format(label, count))
            report.write("\nPython audit guard enabled; not an OS sandbox.\n")
    return 0 if result.wasSuccessful() and result.testsRun > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
