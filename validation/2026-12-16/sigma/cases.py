"""Additional scenarios and independent expected group counts for Review 01."""
from ordered import KEYS


def cases(plan):
    stream, stages, window_ms = plan
    start = 1_799_999_999_999
    rows = [dict(Scope='scope-01', Device='vm', LinkId='group', RecordId=f'r{i}',
                 Stream=stream, Stage=s, EventMs=start+i) for i, s in enumerate(stages)]

    def edit(i, **delta):
        out = rows.copy()
        out[i] = rows[i] | delta
        return out

    def add(i, **delta):
        return rows + [rows[i] | delta]

    yield 'ordered_crosses_bucket', rows, 1
    yield 'interleaved_isolated_groups', [ev for row in rows for ev in (row, row | {'Device':'secondary'})], 2
    yield 'one_complete_and_one_split', rows + [r | {'Scope':'second'} for r in rows[:-1]], 1
    yield 'late_first_arrival', rows[1:] + rows[:1], 1
    yield 'reverse_arrival', rows[::-1], 1
    yield 'exact_repeats', rows*3, 1
    yield 'clock_before_first', edit(-1, EventMs=start-1), 0
    yield 'span_minus_one', edit(-1, EventMs=start+window_ms-1), 1
    yield 'span_exact', edit(-1, EventMs=start+window_ms), 0
    yield 'span_plus_one', edit(-1, EventMs=start+window_ms+1), 0
    yield 'invalid_clock', edit(-1, EventMs=None), 0
    yield 'zero_clock', edit(-1, EventMs=0), 0
    yield 'missing_record', edit(-1, RecordId=None), 0
    yield 'empty_record', edit(-1, RecordId=''), 0
    yield 'reused_record', edit(-1, RecordId=rows[0]['RecordId']), 0
    yield 'wrong_stream', edit(0, Stream='elsewhere'), 0
    yield 'upper_stream_outside_contract', edit(0, Stream=stream.upper()), 0
    yield 'upper_stage_outside_contract', edit(0, Stage=stages[0].upper()), 0
    yield 'extra_unrelated_stream', add(0, Stream='other', RecordId='other'), 1
    yield 'extra_unrelated_stage', add(1, Stage='other', RecordId='other'), 1
    yield 'duplicate_stage_other_time', add(-1, EventMs=start+12), 0
    yield 'conflict_beyond_window', add(-1, EventMs=start+window_ms+1, RecordId='extra'), 0
    yield 'extra_empty_record_filtered', add(-1, RecordId=''), 1
    yield 'extra_invalid_clock_filtered', add(-1, EventMs=None), 1
    yield 'duplicate_plus_missing', rows[1:] + [rows[-1] | {'RecordId':'extra'}], 0
    for field in KEYS:
        yield 'split_'+field, edit(-1, **{field:'alt'}), 0
        yield 'empty_'+field, [r | {field:''} for r in rows], 0
        yield 'null_'+field, [r | {field:None} for r in rows], 0
        yield 'separate_'+field, rows + [r | {field:'alt'} for r in rows], 2
    for i, stage in enumerate(stages):
        yield 'absent_'+stage, rows[:i] + rows[i+1:], 0
        yield 'conflicting_'+stage, add(i, RecordId='extra'), 0
        if i:
            yield 'tied_'+stage, edit(i, EventMs=rows[i-1]['EventMs']), 0
