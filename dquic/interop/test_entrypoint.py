import os
from pathlib import Path
import subprocess
import tempfile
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


class ServerReadinessCheck(unittest.TestCase):
    wrapper = Path(__file__).with_name("wait_for_server.sh")

    def test_real_requests_wait_for_a_ready_server(self):
        for protocol in ("HTTP/0.9", "HTTP/3"):
            with self.subTest(protocol=protocol), tempfile.TemporaryDirectory() as directory:
                log = Path(directory) / "interop.log"
                log.write_text("Setting up routes...\n")
                command = ["sh", str(self.wrapper), str(log), "sh", "-c", "printf started"]
                with subprocess.Popen(command, env=dict(os.environ, TESTCASE="transfer"),
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
                    try:
                        with self.assertRaises(subprocess.TimeoutExpired):
                            process.communicate(timeout=0.05)
                        log.write_text(f"Serving {protocol} from /www\n")
                        stdout, stderr = process.communicate(timeout=2)
                        self.assertEqual(process.returncode, 0, stderr)
                        self.assertEqual(stdout, "started")
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait()

    def test_unknown_cases_reach_the_original_compliance_guard_immediately(self):
        result = subprocess.run(["sh", str(self.wrapper), "/missing/interop.log", "sh", "-c", "exit 127"],
                                env=dict(os.environ, TESTCASE="unknown"), capture_output=True, timeout=2)
        self.assertEqual(result.returncode, 127)

    def test_ready_wrapper_preserves_arguments_and_exit_status(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "interop.log"
            log.write_text("Serving HTTP/0.9 from /www\n")
            command = ["sh", str(self.wrapper), str(log), "sh", "-c", 'printf "%s" "$1"; exit 7', "client", "an argument"]
            result = subprocess.run(command, env=dict(os.environ, TESTCASE="transfer"), capture_output=True, text=True, timeout=2)
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertEqual(result.stdout, "an argument")


if __name__ == "__main__":
    unittest.main()
