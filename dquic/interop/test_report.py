import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ci import TESTS, selected_tests
from report import PEERS, render_report


RUN = {"id": 12, "run_attempt": 1, "head_sha": "a" * 40,
       "html_url": "https://github.com/genmeta/dquic/actions/runs/12", "conclusion": "failure"}


def write_results(root, peer, client, server, status="succeeded", details="", tests=None):
    directory = root / f"interop-results-{peer}"
    directory.mkdir(exist_ok=True)
    tests = selected_tests(client, server) if tests is None else tests
    data = {"clients": [client], "servers": [server],
            "tests": {str(index): {"name": name} for index, name in enumerate(tests)},
            "results": [[{"name": name, "result": status, "details": details} for name in tests]],
            "measurements": [[]]}
    path = directory / f"{server}_{client}.json"
    path.write_text(json.dumps(data))
    return path


class ReportCheck(unittest.TestCase):
    def test_report_uses_the_run_plan_instead_of_the_publishers_test_list(self):
        for version, total, scenarios in (("legacy", 130, 13), ("current", 148, 15), ("future", 158, 16)):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for peer in PEERS:
                    for client, server in (("dquic", peer), (peer, "dquic")):
                        tests = TESTS[:13] if version == "legacy" else selected_tests(client, server)
                        if version == "future":
                            tests = (*tests, "future-probe")
                        write_results(root, peer, client, server, tests=tests)
                # workflow_run uses main's reporter even when the PR adds new scenarios.
                with patch("ci.TESTS", TESTS[:13]):
                    report = render_report(root, dict(RUN, conclusion="success"), [])
                self.assertIn(f"{total} passed · 0 failed · 0 unsupported · 0 missing", report)
                self.assertIn(f"{scenarios} selected scenarios", report)
                self.assertNotIn("Missing or invalid results", report)
                if version != "legacy":
                    self.assertIn("| keyupdate | ✅ | ✅ |", report)
                    self.assertIn("| http3 | — | — |", report)
                if version == "future":
                    self.assertIn("| future-probe | ✅ | ✅ |", report)

    def test_complete_matrix_and_job_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for peer in PEERS:
                write_results(root, peer, "dquic", peer)
                write_results(root, peer, peer, "dquic")
            report = render_report(root, dict(RUN, conclusion="success"), [
                {"name": "image", "conclusion": "success", "html_url": RUN["html_url"] + "/job/1"},
                {"name": "interop (quic-go)", "conclusion": "success", "html_url": RUN["html_url"] + "/job/2"},
            ])
        self.assertIn("148 passed · 0 failed · 0 unsupported · 0 missing", report)
        self.assertIn("| http3 | — | — |", report)
        self.assertIn("| keyupdate | ✅ | ✅ |", report)
        self.assertIn("HTTP/3 via h3x", report)
        self.assertIn("[image: success]", report)
        self.assertIn("/job/1", report)
        self.assertIn("[quic-go: success]", report)
        self.assertIn("/job/2", report)
        self.assertIn("dquic → quic-go", report)
        self.assertIn("quic-go → dquic", report)

    def test_msquic_results_and_current_certificate_support_are_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_results(root, "msquic", "dquic", "msquic")
            write_results(root, "msquic", "msquic", "dquic")
            report = render_report(root, RUN, [])
        self.assertIn("28 passed · 0 failed · 0 unsupported · 120 missing", report)
        self.assertIn("dquic → msquic", report)
        self.assertIn("msquic → dquic", report)
        self.assertNotIn("nine-certificate chain beyond", report)
        self.assertIn("16 supplied certificates", report)

    def test_partial_matrix_keeps_failures_unsupported_and_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = write_results(root, "quic-go", "dquic", "quic-go")
            data = json.loads(path.read_text())
            data["results"][0][0]["result"] = "failed"
            data["results"][0][1]["result"] = "unsupported"
            data["results"][0][2]["result"] = None
            path.write_text(json.dumps(data))
            report = render_report(root, RUN, [])
        self.assertIn("12 passed · 1 failed · 1 unsupported · 134 missing", report)
        self.assertIn("❌", report)
        self.assertIn("➖", report)
        self.assertIn("❓", report)

    def test_invalid_results_are_never_counted_as_passes(self):
        for change in ("duplicate", "wrong_direction", "invalid_json", "missing_measurements",
                       "missing_test", "unexpected_test", "missing_plan", "duplicate_plan", "invalid_plan", "empty_plan"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = write_results(root, "quic-go", "dquic", "quic-go")
                data = json.loads(path.read_text())
                if change == "duplicate":
                    data["results"][0][-1] = data["results"][0][0]
                elif change == "wrong_direction":
                    data["clients"] = ["quic-go"]
                elif change == "missing_measurements":
                    data.pop("measurements")
                elif change == "missing_test":
                    data["results"][0].pop()
                elif change == "unexpected_test":
                    data["results"][0].append({"name": "undeclared-test", "result": "succeeded"})
                elif change == "missing_plan":
                    data.pop("tests")
                elif change == "duplicate_plan":
                    data["tests"]["duplicate"] = next(iter(data["tests"].values()))
                elif change == "invalid_plan":
                    data["tests"] = []
                elif change == "empty_plan":
                    data["tests"] = {}
                path.write_text("{" if change == "invalid_json" else json.dumps(data))
                report = render_report(root, RUN, [])
                self.assertIn("0 passed · 0 failed · 0 unsupported · 148 missing", report)
                self.assertIn("Missing or invalid results", report)

    def test_scenario_names_cannot_inject_markup_or_mentions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_results(root, "quic-go", "dquic", "quic-go",
                          tests=(*TESTS, "<script>|@someone [click](url)"))
            report = render_report(root, RUN, [])
        self.assertIn("16 passed", report)
        self.assertIn("&lt;script&gt;", report)
        self.assertNotIn("<script>", report)
        self.assertNotIn("@someone", report)
        self.assertNotIn("[click]", report)

    def test_missing_declared_scenario_is_missing_instead_of_not_selected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for peer in PEERS:
                write_results(root, peer, "dquic", peer)
                write_results(root, peer, peer, "dquic")
            path = write_results(root, "quic-go", "dquic", "quic-go", tests=(*TESTS, "future-probe"))
            data = json.loads(path.read_text())
            data["results"][0].pop()
            path.write_text(json.dumps(data))
            report = render_report(root, RUN, [])
        self.assertIn("133 passed · 0 failed · 0 unsupported · 16 missing", report)
        self.assertIn("| future-probe | ❓ | — |", report)

    def test_untrusted_details_cannot_inject_markup_or_mentions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_results(root, "quic-go", "dquic", "quic-go", "failed",
                          "</details>\n| [click](https://example.com) @someone `code` " + "x" * 10000)
            report = render_report(root, RUN, [])
        self.assertNotIn("@someone", report)
        self.assertNotIn("[click]", report)
        self.assertNotIn("https://example.com)", report)
        self.assertIn("&lt;/details&gt;", report)
        self.assertLess(len(report), 60000)

    def test_unknown_and_nonstring_statuses_remain_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = write_results(root, "quic-go", "dquic", "quic-go")
            data = json.loads(path.read_text())
            for entry, status in zip(data["results"][0], ("unknown", {"succeeded": True}, ["succeeded"])):
                entry["result"] = status
            path.write_text(json.dumps(data))
            report = render_report(root, RUN, [])
        self.assertIn("12 passed · 0 failed · 0 unsupported · 136 missing", report)


if __name__ == "__main__":
    unittest.main()
