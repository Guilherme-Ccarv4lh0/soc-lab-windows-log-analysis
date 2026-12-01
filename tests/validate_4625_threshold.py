#!/usr/bin/env python3
"""Validate the lab's 4625 threshold fixtures without touching Windows logs."""

from __future__ import annotations

import csv
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

WINDOW = timedelta(minutes=5)
THRESHOLD = 10
FIXTURE_PATH = Path(__file__).with_name("4625-threshold-fixtures.csv")

REQUIRED_COLUMNS = {
    "test_case_id",
    "timestamp_utc",
    "event_id",
    "computer",
    "target_domain",
    "target_user",
    "expected_alert",
}


def parse_timestamp(value: str) -> datetime:
    """Parse ISO-8601 timestamp and require explicit timezone information."""
    normalized = value.strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must include timezone: {value!r}")
    return parsed


def max_events_in_window(events: list[datetime]) -> int:
    """Return the maximum event count in any rolling five-minute window."""
    ordered = sorted(events)
    left = 0
    maximum = 0

    for right, current in enumerate(ordered):
        while current - ordered[left] > WINDOW:
            left += 1
        maximum = max(maximum, right - left + 1)

    return maximum


def load_fixtures(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise FileNotFoundError(f"Fixture CSV not found: {path}")

    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        columns = set(reader.fieldnames or [])
        missing = REQUIRED_COLUMNS - columns
        if missing:
            raise ValueError(f"CSV missing required columns: {', '.join(sorted(missing))}")

        rows = list(reader)

    if not rows:
        raise ValueError("Fixture CSV contains no records")

    return rows


def evaluate(rows: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Evaluate each isolated test case using host/domain/target-user grouping."""
    grouped: dict[tuple[str, str, str, str], list[datetime]] = defaultdict(list)
    expected: dict[str, bool] = {}

    for row in rows:
        case_id = row["test_case_id"].strip()
        if not case_id:
            raise ValueError("Found a record without test_case_id")

        expected_value = row["expected_alert"].strip().lower()
        if expected_value not in {"true", "false"}:
            raise ValueError(f"Invalid expected_alert for {case_id}: {expected_value!r}")

        expected_alert = expected_value == "true"
        if case_id in expected and expected[case_id] != expected_alert:
            raise ValueError(f"Inconsistent expected_alert values for {case_id}")
        expected[case_id] = expected_alert

        if row["event_id"].strip() != "4625":
            continue

        key = (
            case_id,
            row["computer"].strip(),
            row["target_domain"].strip(),
            row["target_user"].strip(),
        )
        grouped[key].append(parse_timestamp(row["timestamp_utc"]))

    results: list[dict[str, Any]] = []

    for case_id, should_alert in sorted(expected.items()):
        maxima = [
            max_events_in_window(times)
            for (case, _computer, _domain, _user), times in grouped.items()
            if case == case_id
        ]
        maximum = max(maxima, default=0)
        actual_alert = maximum >= THRESHOLD

        results.append(
            {
                "case_id": case_id,
                "max_in_5m": maximum,
                "expected": should_alert,
                "actual": actual_alert,
                "passed": actual_alert == should_alert,
            }
        )

    return results


def main() -> int:
    try:
        rows = load_fixtures(FIXTURE_PATH)
        results = evaluate(rows)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"Rule: {THRESHOLD}+ Event ID 4625 per host/domain/user in {WINDOW}")
    print("-" * 78)

    for result in results:
        expected = "ALERT" if result["expected"] else "NO ALERT"
        actual = "ALERT" if result["actual"] else "NO ALERT"
        status = "PASS" if result["passed"] else "FAIL"
        print(
            f'{status:4}  {result["case_id"]:34} '
            f'max={result["max_in_5m"]:2}  expected={expected:8} actual={actual}'
        )

    passed = sum(1 for result in results if result["passed"])
    print("-" * 78)
    print(f"Result: {passed}/{len(results)} test cases passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
