"""SQLite stage joins for the five pinned Review 01 Sigma contracts."""
from collections import defaultdict
import sqlite3

# Only these normalized grouping fields are permitted by review.run.contract().
KEYS = ('Scope', 'Device', 'LinkId')
FIELDS = (*KEYS, 'Stream', 'Stage', 'EventMs', 'RecordId')


def compile_sql(stream, stages, window_ms, strict):
    """The diagnostic profile relaxes the upper bound and identity checks."""
    n = len(stages)
    names = [f'e{i}' for i in range(n)]
    group = ', '.join(KEYS)
    predicates = [f'{a}.Stage=?' for a in names]
    predicates += [f'{a}.EventMs < {b}.EventMs' for a, b in zip(names, names[1:])]
    predicates.append(f"{names[-1]}.EventMs-e0.EventMs {'<' if strict else '<='} ?")
    projection = [f'e0.{key}' for key in KEYS]
    projection += [f'{a}.EventMs' for a in names] + [f'{a}.RecordId' for a in names]
    joins = [f'JOIN events AS {a} USING ({group})' for a in names[1:]]
    valid = nonempty = ''
    if strict:
        nonempty = ''.join(f" AND {key}<>''" for key in (*KEYS, 'RecordId'))
        valid = f""", valid_groups AS (
            SELECT {group} FROM events GROUP BY {group}
            HAVING COUNT(*)={n} AND COUNT(DISTINCT RecordId)={n}
        )"""
        joins.append(f'JOIN valid_groups USING ({group})')
    sql = f"""
        WITH events AS (
          SELECT DISTINCT {group},Stage,EventMs,RecordId FROM stream_rows
          WHERE Stream=? AND Stage IN ({','.join('?' * n)}) AND EventMs>0 {nonempty}
        ) {valid}
        SELECT {', '.join(projection)} FROM events AS e0
        {' '.join(joins)}
        WHERE {' AND '.join(predicates)}
    """
    return sql, [stream, *stages, *stages, window_ms]


class Lab:
    def __init__(self):
        self.db = sqlite3.connect(':memory:')
        self.db.execute('PRAGMA temp_store=MEMORY')
        self.db.execute('CREATE TABLE stream_rows(' + ','.join(FIELDS) + ')')

    def load(self, rows):
        self.db.execute('DELETE FROM stream_rows')
        self.db.executemany('INSERT INTO stream_rows VALUES (?,?,?,?,?,?,?)',
                            (tuple(r[k] for k in FIELDS) for r in rows))

    def run(self, plan, strict=True):
        sql, params = compile_sql(*plan, strict)
        columns = len(KEYS)
        split = columns + len(plan[1])
        groups = defaultdict(set)
        for row in self.db.execute(sql, params):
            groups[row[:columns]].add((row[columns:split], row[split:]))
        if not strict:
            return set(groups)
        if any(len(pairs) != 1 for pairs in groups.values()):
            raise ValueError('Non-unique output')
        return {key: next(iter(pairs)) for key, pairs in groups.items()}

    def close(self):
        self.db.close()
