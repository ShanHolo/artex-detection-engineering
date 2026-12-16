"""Portable event contract. Only the local replay may write normalized evidence."""
from datetime import datetime, timezone, timedelta
import hashlib

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
SCOPE = 'air-ds-2026-001-v1'
FIELDS = ('Scope', 'Stream', 'LinkId', 'Device', 'Stage', 'EventMs', 'RecordId')


def fact(stream, key, device, stage, timestamp, record):
    """One observed stage of a candidate, using event time and scoped source identifiers."""
    if timestamp.utcoffset() is None:
        raise ValueError('UTC offset required')
    if not all(isinstance(s, str) and s.strip() for s in (stream, key, device, stage, record)):
        raise ValueError('Empty or non-string identity')
    ms = (timestamp - EPOCH) // timedelta(milliseconds=1)
    # Fixed-width IDs avoid oversized keywords. The same input has the same output on replay.
    ref = hashlib.sha256(key.encode('utf-8')).hexdigest()
    return dict(zip(FIELDS, (SCOPE, stream, ref, device.lower(), stage, ms, record), strict=True))
