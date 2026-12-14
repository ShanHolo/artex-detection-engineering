"""One-off verification with synthetic inputs on isolated CI instances only."""
import time, sys, json, traceback
import run, local_lab

engine = sys.argv[1]
deadline=time.monotonic()+145
while True:
    try:
        if engine=="kql":
            assert local_lab.Kusto().query("print Ready=1")==[{"Ready":1}]
        else:
            local_lab.Elastic.identity()
        break
    except Exception as e:
        if time.monotonic() > deadline:
            raise TimeoutError("Readiness failed") from e
        time.sleep(2)

data, queries, expected, info = run.prepare(engine)
lab = local_lab.Kusto() if engine=="kql" else local_lab.Elastic()
lab.prepare(data,info["input_rows"])
results={}
for rid,text in queries.items():
    try:
        got=sorted(run.normalize(rid,r) for r in lab.query(text))
        want=sorted(expected[rid])
        if got!=want:
            print("Differences for synthetic",engine,rid,"unexpected", [r for r in got if r not in want][:3], "missing", [r for r in want if r not in got][:3])
            raise AssertionError("Unexpected rows or multiplicity")
        results[rid]=len(got)
        print("PASS",engine,rid,len(got),"exact matches")
    except Exception as exc:
        print("FAIL",engine,rid,str(exc)[:650])
        traceback.print_exc(limit=4)
print("ARTEX_RESULT",json.dumps(dict(engine=engine,observed=results,**info),sort_keys=True))
if len(results)!=len(queries):sys.exit(1)
