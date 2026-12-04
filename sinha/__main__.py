"""CLI entrypoint for ``python -m sinha``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
