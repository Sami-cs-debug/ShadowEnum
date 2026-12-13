"""Allow running ShadowEnum via `python -m shadowenum`."""

import sys

from shadowenum.cli import main

if __name__ == "__main__":
    sys.exit(main())
