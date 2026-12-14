"""Model whole-bucket rechecks using the earliest time BOTH sides of a valid pair had arrived."""
import datetime as dt, json
from pathlib import Path
src=Path(__file__).resolve().parents[2]/'04-cross-domain-correlation'/'replay-results.json'
data=json.loads(src.read_text())
def utc(value): return dt.datetime.fromisoformat(value.replace('Z','+00:00'))
def simulate(group,minutes):
    rec=group['Elastic']['run']
    buckets=list(zip(rec['utc_buckets'],rec['first_available_utc_by_bucket'],strict=True))
    assert len(buckets)==rec['groups']
    assert len({k for k,_ in buckets})==len(buckets)
    delay=[round((utc(first)-utc(start)).total_seconds()-minutes*60,3) for start,first in buckets]
    eligible=[sum(delta<=grace for delta in delay) for grace in [0,300,600]]
    assert sorted(eligible)==eligible
    return {'bucket_minutes':minutes,'groups':len(delay),'delay_after_close_seconds':delay,'available_by_close':eligible[0],'available_by_close_plus_5m':eligible[1],'available_by_close_plus_10m':eligible[2]}
if __name__=='__main__':
    out={key:simulate(data[key],m) for key,m in [('001',5),('002',2)]}
    print(json.dumps(out,indent=2))
