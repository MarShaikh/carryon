"""`carryon capture` driven over a synthetic home, the way these suites call it.

capture.run takes the Adapters it captures from; the suites mostly want the raw registry, and
some want the Manifest the capture described, which is what collecting the same Choice gives.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from carryon import capture, setup  # noqa: E402
from carryon.adapters import ADAPTERS  # noqa: E402
from carryon.model import SETUP_CATEGORIES  # noqa: E402
from tests import capturing  # noqa: E402


def run(out, *, home, dry=True, want_agents=None, want_categories=None, archive=None,
        verbose=False, adapters=None):
    """(exit code, the Manifest captured, or None when the capture was refused)."""
    choice = setup.Choice(ADAPTERS if adapters is None else adapters,
                          frozenset(want_categories or SETUP_CATEGORIES),
                          None if want_agents is None else frozenset(want_agents),
                          verbose=verbose)
    code = capture.run(pathlib.Path(out), archive, pathlib.Path(home), choice, apply=not dry)
    collected = setup.collect(pathlib.Path(home), choice.adapters, choice.categories,
                              choice.agents)
    return code, collected.manifest if isinstance(collected, setup.Collected) else None
