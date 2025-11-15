#!/usr/bin/env python3
"""CLI entrypoint wrapper."""

from decoy_honeypot.cli import main

if __name__ == "__main__":
    import sys
    sys.exit(main())

