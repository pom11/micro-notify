"""Child process for the two-real-processes counter race test.

Usage: ``python _counter_race_worker.py COUNTER ITERATIONS START_TS READY_FILE``

Signals readiness by creating READY_FILE, spins until the shared wall-clock
START_TS, then calls :func:`micro_notify.guard.record_send` ITERATIONS times
against a duck-typed config — no config file, no keychain, no network. The
parent counts the final counter value: serialised writers must land exactly
``workers * ITERATIONS``.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path
from types import SimpleNamespace

from micro_notify import guard


def main(argv: list[str]) -> int:
    counter = Path(argv[1])
    iterations = int(argv[2])
    start_at = float(argv[3])
    ready = Path(argv[4])

    config = SimpleNamespace(paths=SimpleNamespace(counter_file=counter))
    ready.write_text("ready", encoding="utf-8")
    while time.time() < start_at:
        time.sleep(0.001)
    for _ in range(iterations):
        guard.record_send(config)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
