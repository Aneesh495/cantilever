"""Offline checks for benchmark evidence, not the PKI or network service."""
import contextlib
import io
import sys
import unittest
from unittest.mock import patch
import pki_bench


class BenchmarkTests(unittest.TestCase):
    def test_unreachable_service_is_failure(self):
        with patch.object(sys, "argv", ["pki_bench.py"]), patch.object(pki_bench.urllib.request, "urlopen", side_effect=OSError("unreachable")), contextlib.redirect_stdout(io.StringIO()):
            self.assertNotEqual(pki_bench.main(), 0)

    def test_failed_requests_cannot_be_reported_as_success(self):
        with patch.object(sys, "argv", ["pki_bench.py"]), patch.object(pki_bench.urllib.request, "urlopen"), patch.object(pki_bench, "benchmark_endpoint", return_value=[1.0] * 299), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertNotEqual(pki_bench.main(), 0)
            self.assertIn("1 failed", out.getvalue())

    def test_complete_sample_passes(self):
        with patch.object(sys, "argv", ["pki_bench.py"]), patch.object(pki_bench.urllib.request, "urlopen"), patch.object(pki_bench, "benchmark_endpoint", return_value=[1.0] * 300), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(pki_bench.main(), 0)


if __name__ == "__main__":
    unittest.main()
