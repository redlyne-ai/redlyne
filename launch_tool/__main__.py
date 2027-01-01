"""`python -m redlyne`, where the command `redlyne` isn't on PATH."""
import sys

if not getattr(sys.flags, "safe_path", False):
    # Python looks for modules in the current folder first, and the code to check
    # can have a `json.py` of its own. It must not run.
    del sys.path[0]

from .cli import run  # noqa: E402

run()
