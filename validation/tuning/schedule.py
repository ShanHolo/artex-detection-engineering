"""Model AOF-CLD-001 at five-minute intervals. No service access or writes."""
import argparse
import gzip
import json
from datetime import datetime
from hashlib import file_digest
from pathlib import Path

SCHEDULE = (Path(__file__).resolve().parents[2] / "02-cloud-detection-engineering" /
            "detections/AOF-CLD-001/tuned/elastic-schedule.json")
settings = json.loads(SCHEDULE.read_text())
if settings != {"interval": "5m", "from": "now-23m", "to": "now"}:
    raise ValueError("Check the Elastic schedule against the tested lab settings")
PERIOD = int(settings["interval"][:-1]) * 60_000
WINDOW = int(settings["from"][4:-1])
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


def measure(rows, minutes, extra_seconds=0):
    """Test the same source documents at every whole-second start offset."""
    available = [(key, t, ingested + extra_seconds * 1000) for key, t, ingested in rows]
    per_offset = []
    for seconds in range(PERIOD // 1000):
        counts = [appearances(t, a, minutes * 60_000, seconds * 1000) for _, t, a in available]
        result = sum(c > 0 for c in counts), sum(counts)
        if seconds in (0, 60, 120, 180, 240, 299):
            assert result == run_ticks(available, minutes, seconds * 1000)
        per_offset.append(result)
    seen, hits = zip(*per_offset)
    return dict(unique_range=[min(seen), max(seen)], raw_range=[min(hits), max(hits)],
                aligned_unique=seen[0], aligned_raw=hits[0], aligned_repeats=hits[0]-seen[0],
                offsets_with_full_coverage=seen.count(len(rows)))


def replay(root):
    rows, digest = read_events(root)
    assert len(rows) == 344
    summary = {m: measure(rows, m) for m in (5, 10, 15, 20, 21, 22, WINDOW, 25)}
    assert summary[22]["unique_range"] == [344, 344] and summary[21]["unique_range"][0] < 344
    # Extra availability delay is a sensitivity test, not a measured search or alert latency.
    sensitivity = {}
    for minutes in (22, WINDOW):
        series = {0: summary[minutes]}
        series.update({extra: measure(rows, minutes, extra) for extra in (10, 30, 60)})
        sensitivity[minutes] = {
            extra: {k: v[k] for k in ("unique_range", "offsets_with_full_coverage")}
            for extra, v in series.items()
        }
    assert [v["offsets_with_full_coverage"] for v in sensitivity[22].values()] == [300, 295, 275, 197]
    assert all(v["offsets_with_full_coverage"] == 300 for v in sensitivity[WINDOW].values())
    return dict(rule="AOF-CLD-001", source="Elastic", sha256=digest, start=START, end_exclusive=END,
                records=len(rows), max_delay_ms=max(a-t for _, t, a in rows), period_seconds=PERIOD // 1000,
                whole_second_offsets=PERIOD // 1000, window_minutes=summary, lab_schedule=settings,
                simulated_extra_delay_seconds_by_window=sensitivity)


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
    # A document visible at second 1,321 is too late for 22 minutes, inside 23.
    assert appearances(0, 1_321_000, 22 * 60_000, 125_000) == 0
    assert appearances(0, 1_321_000, WINDOW * 60_000, 125_000) == 1
    assert run_ticks([(("a", "1"), 0, 1_321_000)], WINDOW, 125_000) == (1, 1)
    return len(cases) + 4


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dataset", type=Path)
    args = ap.parse_args()
    output = {"synthetic_checks": controls()}
    if args.dataset:
        output["replay"] = replay(args.dataset)
    print(json.dumps(output, indent=2))
