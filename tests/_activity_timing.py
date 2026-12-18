"""How the redactor's complexity tests measure time: the least CPU time of the work, not one wall-clock reading.

Those tests compare the cost of a hostile text with the cost of a quarter of it (linear work costs 4 times as much,
quadratic work 16 times) and hold a few costs under a fixed bound. Read from the wall clock, the cost of a call
includes every moment its thread was not running: beside other xdist workers on a loaded machine one larger run was
preempted while the smaller one was not, and linear work looked 10 to 40 times as expensive.

Two things make the reading independent of the load:

- the clock is the calling thread's CPU time (:func:`time.thread_time`), which stands still while the thread waits
  for a core;
- what is compared is the least reading of several. A slower core, a cold cache or a collector pass only ever add
  to a reading, so the least one is the closest to the work's own cost, and one more reading can correct a cost
  that was read too high but can never make quadratic work read as linear: its larger run costs 16 times its
  smaller one in every pair of readings. Sampling therefore stops as soon as the bound holds, and goes on (up to
  :data:`MAX_ROUNDS`, within :data:`BUDGET_SECONDS`) only while it does not.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable

#: Windows counts a thread's CPU time in scheduler ticks (about 15.6 ms), coarser than most of the work measured
#: here, so there the wall clock stays.
_clock: Callable[[], float] = time.perf_counter if sys.platform == "win32" else time.thread_time

#: The most readings of one piece of work.
MAX_ROUNDS = 25

#: Wall-clock seconds after which no further reading is started (work that really is slow fails without 25 runs).
BUDGET_SECONDS = 60.0

#: Readings of the smaller work before the first comparison: a smaller cost read too high is the one error that
#: could let a bound hold when it should not.
_FIRST_SMALL_READINGS = 3


def cpu_seconds(work: Callable[[], object]) -> float:
    """One reading: the CPU seconds the calling thread spends in ``work``."""
    started = _clock()
    work()
    return _clock() - started


def least_seconds(work: Callable[[], object], *, under: float) -> float:
    """The least reading of ``work``, read again until it is ``under`` the bound or the rounds run out."""
    deadline = time.monotonic() + BUDGET_SECONDS
    least = cpu_seconds(work)
    for _ in range(MAX_ROUNDS - 1):
        if least < under or time.monotonic() >= deadline:
            break
        least = min(least, cpu_seconds(work))
    return least


def least_pair(
    small: Callable[[], object], large: Callable[[], object], *, within: Callable[[float, float], bool]
) -> tuple[float, float]:
    """The least readings of ``small`` and of ``large``, read again in turn until ``within(small, large)`` holds
    or the rounds run out. The caller asserts on the pair it gets back."""
    deadline = time.monotonic() + BUDGET_SECONDS
    least_small = min(cpu_seconds(small) for _ in range(_FIRST_SMALL_READINGS))
    least_large = cpu_seconds(large)
    for _ in range(MAX_ROUNDS - 1):
        if within(least_small, least_large) or time.monotonic() >= deadline:
            break
        least_small = min(least_small, cpu_seconds(small))
        least_large = min(least_large, cpu_seconds(large))
    return least_small, least_large
