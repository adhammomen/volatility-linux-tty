"""Makes ttylib importable without Volatility's plugin loader."""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "plugins" / "linux"))
