"""Runs `python3 -m audit_trail`."""
import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
