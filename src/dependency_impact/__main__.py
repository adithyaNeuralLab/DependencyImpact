"""Module entry point for `python -m dependency_impact`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
