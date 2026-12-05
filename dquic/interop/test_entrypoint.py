import os
from pathlib import Path
import subprocess
import unittest


class EntrypointCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Execute the real guard before the container-specific network setup.
        cls.guard, separator, _ = Path(__file__).with_name("run_endpoint.sh").read_text().partition("\n/setup.sh\n")
        if not separator:
            raise AssertionError("entrypoint must check TESTCASE before network setup")

    def run_case(self, testcase):
        environment = dict(os.environ)
        if testcase is None:
            environment.pop("TESTCASE", None)
        else:
            environment["TESTCASE"] = testcase
        return subprocess.run(["bash", "-c", self.guard], env=environment, capture_output=True, text=True)

    def test_supported_cases_reach_network_setup(self):
        for testcase in ("handshake", "transfer", "multiconnect", "keyupdate", "http3"):
            with self.subTest(testcase=testcase):
                result = self.run_case(testcase)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_unknown_and_missing_cases_exit_127(self):
        for testcase in (None, "", "unknown", "resumption", "keyupdate-extra"):
            with self.subTest(testcase=testcase):
                self.assertEqual(self.run_case(testcase).returncode, 127)


if __name__ == "__main__":
    unittest.main()
