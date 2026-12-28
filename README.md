# logveil

`logveil` is a dependency-free, local-only Python CLI for preparing logs before you share them. It removes common ANSI terminal escape sequences and masks several recognizable credential forms from stdin or files.

It never sends input anywhere: there are no network dependencies, telemetry hooks, or remote services. It is a small first release (0.1.0), not a guarantee that every secret in every log will be found. Always review the output yourself before sharing.

## What it masks

The initial patterns cover common named fields such as `password`, `api_key`, `secret`, `token`, and `private_key`, plus bearer tokens, AWS access-key IDs, GitHub-style tokens, Slack-style tokens, and JWT-shaped values. ANSI CSI/OSC terminal sequences are stripped.

Pattern coverage is intentionally conservative. Unusual credential formats, secrets embedded in arbitrary prose, binary data, and values split across unusual formatting may not be detected. The tool does not currently provide an allowlist or custom pattern configuration; keeping the scope fixed makes its behavior easier to review.

## Install locally

> **PyPI name warning:** This project is not published on PyPI as `logveil`. That name belongs to an unrelated package. Do not run `pip install logveil` expecting this repository; use the checkout instructions below.

This repository is not claiming a PyPI release. From a checkout, install the command in an isolated environment:

```console
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

For a checkout-only run without installing, use the module path:

```console
PYTHONPATH=src python -m logveil.cli < app.log
```

## Usage

Read stdin:

```console
logveil < app.log > safe.log
```

Read one or more local files (output is written to stdout; source files are not modified):

```console
logveil app.log worker.log > safe.log
```

Choose a replacement marker:

```console
logveil --replacement '<hidden>' app.log
```

Input is decoded as UTF-8 with replacement for invalid bytes. No input is uploaded or retained by the program.

## Development and tests

The test suite uses only Python's standard library:

```console
python -m unittest discover -s tests -v
```

Supported Python versions: 3.9+.

## Security and limitations

`logveil` is a convenience filter, not a DLP system, secret scanner, or cryptographic eraser. It can produce false negatives and may also redact a value that happens to follow a credential-like field name. Review the cleaned log and the original handling process before publication. Avoid passing highly sensitive logs to any tool you have not reviewed.

## License

MIT. See [LICENSE](LICENSE).
