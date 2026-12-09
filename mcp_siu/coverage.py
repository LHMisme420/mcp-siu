"""Deterministic qualification of periodic monitoring observations."""

from datetime import datetime, timedelta, timezone


def qualify_coverage(start, end, observations, interval_minutes=15):
    if start.tzinfo is None or end.tzinfo is None:
        raise ValueError("Timezone-aware timestamps required")

    start = start.astimezone(timezone.utc)
    end = end.astimezone(timezone.utc)

    if end <= start or interval_minutes <= 0:
        raise ValueError("Invalid monitoring window")

    interval = timedelta(minutes=interval_minutes)
    expected = (end - start) // interval
    slots = {}

    for ts, status in observations:
        if ts.tzinfo is None:
            raise ValueError("Timezone-aware observation required")

        ts = ts.astimezone(timezone.utc)

        if not start <= ts < end:
            continue

        slot = (ts - start) // interval

        if slot >= expected:
            continue

        passed = status == 404
        slots[slot] = slots.get(slot, True) and passed

    successful = sum(slots.values())
    failed = len(slots) - successful
    missing = expected - len(slots)

    return {
        "window_start_utc": start.isoformat(),
        "window_end_utc": end.isoformat(),
        "interval_minutes": interval_minutes,
        "provenance": "CALLER_SUPPLIED",
        "expected_intervals": expected,
        "observed_intervals": len(slots),
        "successful_intervals": successful,
        "failed_intervals": failed,
        "missing_intervals": missing,
        "observation_coverage_pct": (
            round(100 * len(slots) / expected, 2)
            if expected else None
        ),
        "status": (
            "NOT_ESTABLISHED" if not expected or not slots else
            "INCOMPLETE" if missing else
            "COMPLETE_WITH_FAILURES" if failed else
            "COMPLETE"
        ),
        "continuous_uptime": "NOT_ESTABLISHED",
    }
