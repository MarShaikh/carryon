"""`carryon pair`: a one-time code that lets another machine join this Archive (ADR-0005).

The master key is wrapped under the code's secret and left on the Destination under its
locator, beside the Index revision this machine has seen, so the joining machine starts with a
revision it can refuse a rollback against.
"""

import argparse
import time
from pathlib import Path

from carryon import archive, crypto, destinations, lock, pairing
from carryon import state as states
from carryon.commands import common


def run(_args: argparse.Namespace, home: Path) -> int:
    home = Path(home)
    cfg, dest = common.open_destination(home)
    master = common.require_master(home)
    with lock.archive_lock(home):
        index = archive.load_index(dest, master)
        with states.held(home, cfg.destination) as seen:
            states.refuse_removed(seen, index, "pair")
            if index.absent:
                archive.save_index(dest, master, index)
            seen.see(index.revision)
        code = pairing.new_pairing_code()
        parts = pairing.parse_pairing_code(code)  # the same split the joining machine does
        archive.put_pairing(dest, parts.locator, crypto.wrap_key(
            pairing.dump_payload(master, time.time(), index.revision), parts.secret))
    print("Pairing code - on the new machine, run:\n\n"
          f"    carryon init --join {code} --dest {cfg.destination}\n\n"
          "Use it once, within 24 hours.")
    if isinstance(dest, destinations.GitDestination):
        print("This Destination is a git repository, so a used code can still be read from its "
              "history - keep the code private.")
    return 0
