"""Compatibility entry point. Run with Heimdall installed or PYTHONPATH=src."""

from heimdall.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
