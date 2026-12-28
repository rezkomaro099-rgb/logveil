import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from logveil.cli import main
from logveil.masker import redact, strip_ansi


class MaskerTests(unittest.TestCase):
    def test_strips_ansi_sequences(self):
        self.assertEqual(strip_ansi("\x1b[31mFAIL\x1b[0m"), "FAIL")

    def test_masks_named_credentials_without_leaking_values(self):
        samples = [
            "password=correct-horse-battery-staple",
            "api_key: 'sk_test_1234567890'",
            "Authorization: Bearer bearer-secret-123456789",
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
            "token=ghp_1234567890abcdefghijklmnop",
            "session=eyJhbGciOiJIUzI1NiJ9.payload-value.signature-value",
        ]
        output = redact("\n".join(samples))
        for sample in samples:
            value = sample.split("=", 1)[-1].strip(" '\"")
            if "Bearer " in value:
                value = value.split("Bearer ", 1)[1]
            self.assertNotIn(value, output)
        self.assertEqual(output.count("[REDACTED]"), len(samples))

    def test_does_not_change_unrelated_text(self):
        self.assertEqual(redact("INFO listening on port 8080"), "INFO listening on port 8080")


class CliTests(unittest.TestCase):
    def test_reads_stdin_and_supports_custom_replacement(self):
        secret = "stdin-secret-456"
        stdin = io.StringIO(f"token={secret}\n")
        stdout = io.StringIO()
        with patch.object(sys, "stdin", stdin), redirect_stdout(stdout):
            result = main(["--replacement", "<hidden>"])
        self.assertEqual(result, 0)
        self.assertNotIn(secret, stdout.getvalue())
        self.assertIn("<hidden>", stdout.getvalue())

    def test_reads_files_and_masks_values(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample.log"
            secret = "file-secret-789"
            path.write_text(f"password={secret}\n", encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                result = main([str(path)])
            self.assertEqual(result, 0)
            self.assertNotIn(secret, stdout.getvalue())
            self.assertIn("[REDACTED]", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
