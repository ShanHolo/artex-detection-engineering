"""Model AOF-CLD-001 at five-minute intervals. No service access or writes."""
import argparse
import gzip
import json
from datetime import datetime
from hashlib import file_digest
from pathlib import Path

PERIOD = 300_000
ACTION = "microsoft.compute/virtualmachines/runcommand/action"
START = "2026-12-06T18:46:01Z"
END = "2026-12-07T00:05:04Z"


def ms(iso):
    d = datetime.fromisoformat(iso)
    if d.tzinfo is None:
        raise ValueError("An explicit UTC offset is required")
    return int(d.timestamp()) * 1000 + d.microsecond // 1000


def read_events(root):
    base = root / "ELK Logs/ELASTIC-LIVE-20261207"
    name = "logs-azure.activitylogs-mizan"
    path = base / "events" / (name + ".ndjson.gz")
    with path.open("rb") as f:
        digest = file_digest(f, "sha256").hexdigest()
    expected = json.loads((base / "manifest.json").read_text())["streams"][name]["sha256"]
    if digest != expected.lower():
        raise ValueError("Activity stream checksum mismatch")
    lower, upper = ms(START), ms(END)
    rows = []
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            src = rec["_source"]
            event = src["event"]
            if event.get("action", "").lower() != ACTION or event.get("outcome", "").lower() not in ("success", "succeeded"):
                continue
            t = ms(src["@timestamp"])
            if lower <= t < upper:
                key = rec["_index"], rec["_id"]
                if not all(key):
                    raise ValueError("Missing source identity")
                rows.append((key, t, ms(event["ingested"])))
    if len(rows) != len({key for key, _, _ in rows}):
        raise ValueError("Check input for repeated document keys before simulation")
    return rows, digest


def appearances(t, ingested, window, offset):
    # First eligible run at or after availability and strictly after the event.
    first = ((max(t + 1, ingested) - offset + PERIOD - 1) // PERIOD) * PERIOD + offset
    return max(0, 1 + (t + window - first) // PERIOD)


def run_ticks(rows, minutes, offset=0):
    """Independent step-by-step check. Keep one review item per source document."""
    window = minutes * 60_000
    seen = set()
    observations = 0
    start = min(t for _, t, _ in rows) // PERIOD * PERIOD + offset
    end = max(t for _, t, _ in rows) + window
    for tick in range(start, end + 1, PERIOD):
        for key, t, arrival in rows:
            if tick - window <= t < tick and arrival <= tick:
                observations += 1
                seen.add(key)
    return len(seen), observations


def replay(root):
    rows, digest = read_events(root)
    assert len(rows) == 344
    summary = {}
    for minutes in (5, 10, 15, 20, 21, 22, 25):
        per_offset = []
        for seconds in range(300):
            counts = [appearances(t, a, minutes * 60_000, seconds * 1000) for _, t, a in rows]
            result = sum(c > 0 for c in counts), sum(counts)
            if seconds in (0, 60, 120, 180, 240, 299):
                assert result == run_ticks(rows, minutes, seconds * 1000)
            per_offset.append(result)
        seen, hits = zip(*per_offset)
        summary[minutes] = dict(unique_range=[min(seen), max(seen)], raw_range=[min(hits), max(hits)],
                                aligned_unique=seen[0], aligned_raw=hits[0], aligned_repeats=hits[0]-seen[0])
    assert summary[22]["unique_range"] == [344, 344] and summary[21]["unique_range"][0] < 344
    return dict(rule="AOF-CLD-001", source="Elastic", sha256=digest, start=START, end_exclusive=END,
                records=len(rows), max_delay_ms=max(a-t for _, t, a in rows), period_seconds=300,
                whole_second_offsets=300, window_minutes=summary)


def controls():
    cases = [
        (0, 0, 300_000, 0, 1),             # start included, end excluded
        (1, 300_000, 300_000, 0, 1),       # arrives exactly at the tick
        (1, 300_001, 300_000, 0, 0),       # one millisecond late
        (1, 300_001, 600_000, 0, 1),
        (1, 600_002, 600_000, 0, 0),
        (1, 1, 1_320_000, 0, 4),           # overlapping reads
        (1, 1, 1_320_000, 2_000, 5),
        (300_000, 299_999, 300_000, 0, 1),
    ]
    for *args, expected in cases:
        assert appearances(*args) == expected
    assert run_ticks([(("a", "1"), 1, 1), (("b", "1"), 1, 1)], 22) == (2, 8)
    return len(cases) + 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dataset", type=Path)
    args = ap.parse_args()
    output = {"synthetic_checks": controls()}
    if args.dataset:
        output["replay"] = replay(args.dataset)
    print(json.dumps(output, indent=2))
