from app.services.research_engine import analyze, risk, compare

def sample():
    return {'status':'complete','graph':{'nodes':[{'id':x} for x in ['<root>','a','b','x','y']], 'edges':[{'source':a,'target':b} for a,b in [('<root>','a'),('<root>','b'),('a','x'),('b','x'),('a','y')]]},'vulnerabilities':{x:[{'id':'CVE-2025-1234','package_name':x,'cvss_score':8,'context_score':80}] for x in ['x','y']}}
def test_missing_evidence():
    r=risk({'cvss_score':8,'context_score':80}, {},None)
    assert r['lower']==48 and r['upper']==88 and r['coverage']==.6

def test_alternative_paths():
    a=analyze(sample(),{'CVE-2025-1234':.8},{'CVE-2025-1234'},1)
    assert a['propagation'][0]['root']=='a'
    assert a['propagation'][0]['isolated']==1 and a['propagation'][0]['alternative']==1
    assert a['plan']['isolated']==['y']

def test_joint_intervention():
    a=analyze(sample(),{},None,2)
    assert a['plan']['isolated']==['x','y'] and a['plan']['method']=='exact'

def test_partial_comparison():
    before=sample(); after=sample(); after['status']='partial';after['vulnerabilities']={}
    assert not compare(before,after)['comparable'] and not compare(before,after)['no_longer_observed']

def test_candidate_comparison():
    before=sample();after=sample();del after['vulnerabilities']['x']
    assert len(compare(before,after)['no_longer_observed'])==1
