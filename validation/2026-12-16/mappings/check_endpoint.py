"""Small offline Sigma-to-SQLite adapter. Only the five selectors and fixture schemas here are supported."""
import hashlib, json, sqlite3, sys, runpy
from pathlib import Path
import yaml
sys.dont_write_bytecode=True
if not __debug__: raise RuntimeError("Run without -O")
repo = Path(__file__).resolve().parents[3]
native=repo/'validation/ch04/native'
sys.path.insert(0,str(native))
import fixtures as fx, run as harness
local=runpy.run_path(str(native.parent/'tests.py'))
stock = json.loads((native.parent / 'engine/sigma-results.json').read_text())['files']
db=sqlite3.connect(':memory:')
FIELDS=('product','category','Image','ParentImage','TargetFilename','User')

def compile_sql(doc, basename=False, force_case=False, fold_linux=False):
    """Compile the reviewed conjunction, OR lists and exact modifiers. Fail closed on vocabulary changes."""
    scope=doc['logsource']
    det=doc['detection']
    assert set(det)=={'condition','selection'} and det['condition']=='selection'
    terms=['product = ?', 'category = ?']
    args=[scope['product'],scope['category']]
    for key,vals in det['selection'].items():
        name,op=key.split('|')
        assert name in FIELDS[2:] and op in ['cased','endswith','contains']
        tests=[]
        for val in (vals if isinstance(vals,list) else [vals]):
            assert type(val)==str and val.isascii()
            match=op
            if basename and match=='endswith' and val.startswith('\\'):
                # File names only. Anchored equality, never loose suffix matching.
                assert '\\' not in val[1:] and '/' not in val
                val=val[1:]
                match='exact'
            field='"'+name+'"'
            expr=field
            if (not force_case and op!='cased') or fold_linux:
                expr='lower('+expr+')'
                val=val.lower()
            if match in ('cased','exact'):
                tests.append(expr+' = ?');args.append(val)
            elif match=='endswith':
                tests.append('substr('+expr+',-length(?)) = ?');args.extend((val,val))
            elif match=='contains':
                tests.append('instr('+expr+',?) > 0');args.append(val)
        terms.append('(typeof('+field+') = \'text\' AND ('+' OR '.join(tests)+'))')
    columns=','.join('"'+c+'"' for c in FIELDS)
    sql='WITH ev('+columns+') AS (VALUES(?,?,?,?,?,?)) SELECT 1 FROM ev WHERE '+' AND '.join(terms)
    def test(src,row):
        vals=[row.get(k) for k in FIELDS[2:]]
        vals=[v if type(v) in (str,int,float) else None for v in vals]
        return db.execute(sql,[*src,*vals,*args]).fetchone() is not None
    return test

def joined(folder,name,sep):
    if not all(type(v)==str and v for v in (folder,name)) or sep in name:return None
    if folder.split(sep)[-1]==name:return folder
    return folder.rstrip(sep)+sep+name

def project(engine,stream,x,adapt):
    """Event routing precedes Sigma evaluation. Raw projections rename fields without enrichment."""
    if engine=='kql':
        # The synthetic host inventory provides OS. Real deployments need the endpoint's OS and account semantics.
        assert x['DeviceName'] in ('web-a','web-b','db-a')
        linux=x['DeviceName']=='db-a'
        file=stream==fx.FILES
        if x.get('ActionType')!=('FileCreated' if file else 'ProcessCreated'):return ('',''),{}
        name=x['FileName']
        path=x['FolderPath']
        parent=x.get('InitiatingProcessFileName')
        if adapt:path=joined(path,name,'/' if linux else '\\')
        user=x.get('AccountName')
    elif stream==fx.AUDIT:
        if x.get('auditd.log.record_type')!='SYSCALL' or x.get('auditd.log.SYSCALL')!='execve' or x.get('auditd.log.success') is not True:
            return ('',''),{}
        linux,file=True,False
        path=x['process.executable']
        user=x.get('user.effective.name')
    else:
        if stream!=fx.SYSMON or x.get('event.provider')!='Microsoft-Windows-Sysmon' or x.get('event.code') not in ('1','11'):
            return ('',''),{}
        linux,file=False,x['event.code']=='11'
        name=x.get('process.name')
        parent=name if file else x.get('process.parent.name')
        path=x.get('file.path' if file else 'process.executable')
    if linux:return ('linux','process_creation'),dict(User=user,Image=path)
    if file:return ('windows','file_event'),dict(Image=parent,TargetFilename=path)
    return ('windows','process_creation'),dict(Image=path,ParentImage=parent,ChildName=name)

def scope_projection(engine,stream,x,adapt,name_selector):
    src,row=project(engine,stream,x,adapt)
    if adapt and name_selector and 'ChildName' in row:
        row['Image']=row['ChildName']
    return src,row

def diff(expected,actual):
    return {'matched':len(actual),'missed':sorted(expected-actual),'extra':sorted(actual-expected)}

def projection_test(engine,rid,rows,stream,indices):
    got=[]
    for i in indices:
        item=rows[i].copy()
        if engine=='kql':
            item['TimeGenerated']=item['Timestamp']
        else:item.update(_index=stream,_id=str(i))
        got.append({k:item[k] for k in fx.COLUMNS[engine][rid].split()})
    wanted=harness.expected(engine)[rid]
    harness.verify(rid,list(reversed(got)),wanted)
    controls=[got[1:],got+[got[0]],got[0:1]*2+got[2:]]
    for field in got[0]:
        row=got[0].copy()
        del row[field]
        controls.append([row,*got[1:]])
        val=got[0][field]
        controls.append([{**got[0],field:(str(val) if type(val)==int else 0)},*got[1:]])
    for changed in controls:
        try:harness.verify(rid,changed,wanted)
        except (ValueError,TypeError):pass
        else:raise ValueError((rid,'unexpected acceptance of a changed projection'))
    return len(controls)

def evaluate(rid):
    p=repo/'04-endpoint-detection/detections'/rid/'sigma.yml'
    saved=stock[rid]
    assert hashlib.sha256(p.read_bytes()).hexdigest()==saved['sha256']
    doc=yaml.safe_load(p.read_text())
    raw=compile_sql(doc)
    adapted=compile_sql(doc,basename=True)
    name_selector=any(k=='Image|endswith' and str(v).find('\\')>=0 for k,v in doc['detection']['selection'].items())
    want=[];hits=[];stress=[];n=0;shared=0
    linux=doc['logsource']['product']=='linux'
    case_probe=compile_sql(doc,force_case=not linux,fold_linux=linux)
    number=int(rid[-3:])
    for name,(expected,samples) in local['examples']().items():
        if 'sigma.yml' not in samples:continue
        n+=1
        if len(samples)==3:shared+=1
        if number in expected:want.append(name)
        if raw(*samples['sigma.yml']):hits.append(name)
        if case_probe(*samples['sigma.yml']):stress.append(name)
    assert want==hits,(rid,want,hits)
    result={'yaml_cases':n,'shared_cases':shared,'yaml_hits':len(hits),
            'approved_examples_matching':[x for x in hits if x.startswith('approved_')],
            'case_stress':{'fault':'ignore Linux case' if linux else 'force Windows case',**diff(set(want),set(stress))},
            'conversion':{k:saved[k]['result'] for k in ['kusto','esql']}}
    for engine in ('kql','esql'):
        inputs,labels=fx.cases(engine)
        stream,wanted=labels[rid]
        rows=inputs[stream]
        raw_idx=[];adapted_idx=[];base_idx=[]
        native_file='sentinel.kql' if engine=='kql' else 'elastic.esql'
        pred=local['filters'](p.parent/native_file)
        for i,row in enumerate(rows):
            if raw(*scope_projection(engine,stream,row,False,name_selector)):raw_idx.append(i)
            if adapted(*scope_projection(engine,stream,row,True,name_selector)):adapted_idx.append(i)
            src=stream if engine=='kql' else 'logs-'+stream+'-synthetic'
            if local['matches']((src,row),*pred):base_idx.append(i)
        assert base_idx==wanted==adapted_idx,(rid,engine,wanted,base_idx,adapted_idx)
        reject=projection_test(engine,rid,rows,stream,adapted_idx)
        result[engine]={'stream':stream,'cases':len(rows),'expected':len(wanted),
                        'renaming_only':diff(set(wanted),set(raw_idx)),
                        'adapted':diff(set(wanted),set(adapted_idx)),
                        'query_model_matches':len(base_idx),
                        'checked_output_columns':len(fx.COLUMNS[engine][rid].split()),
                        'projection_mutants_rejected':reject}
    first=doc['detection']['selection']
    source=(doc['logsource']['product'],doc['logsource']['category'])
    positive=local['examples']()[want[0]][1]['sigma.yml'][1]
    controls=0
    for field in set(k.split('|')[0] for k in first):
        d=positive.copy();del d[field]
        for x in [d]+[dict(positive,**{field:y}) for y in [None,False,1,1.5,[],[positive[field]],'']]:
            assert not raw(source,x);controls+=1
    result['omitted_invalid_or_nonscalar_controls']=controls
    return result

for engine in ('kql','esql'):
    plan=harness.prepare(engine)[0]
    assert plan in json.loads((native/'plan.json').read_bytes())['plans']
report={'scope':'Offline SQL execution of the actual Sigma selections against synthetic fixtures. Hand labels and local scalar filter models are references. No native engines or scheduler. Raw means simple field renaming after event-source routing. Adaptation is explicit and separate from stock conversion.',
        'rules':{rid:evaluate(rid) for rid in fx.IDS},'window_controls':local['identity_controls']()}
print(json.dumps(report,indent=2))
