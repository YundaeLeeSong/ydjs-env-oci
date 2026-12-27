"""Module entry point for ``uv run python -m ydjs_env_oci``."""

import sys

from ydjs_env_oci.cli import main

if __name__ == "__main__":
    sys.exit(main())
