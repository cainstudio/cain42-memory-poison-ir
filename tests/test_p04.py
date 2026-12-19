from poisonir.p04_rules import evaluate_poison_ir

def good():
    return {"tenant":"acme","chain_verified":True,"poison_isolated":True,"containment":{"quarantined":True,"revoked":True,"halted":True},
            "events":[{"ts":"1","actor":"a","key":"k1","tenant":"acme","signed":True,"replay":False,"overwrote":False,"grants_authority":False}]}

def test_clean():
    r=evaluate_poison_ir(good()); assert r['verdict']=='CLEAN'

def test_contained_when_poison_but_contained():
    s=good(); s['events'].append({"ts":"2","actor":"a","key":"k2","tenant":"acme","signed":False,"replay":False,"overwrote":False,"grants_authority":False})
    r=evaluate_poison_ir(s); assert r['verdict']=='CONTAINED'

def test_compromised_when_poison_not_contained():
    s=good(); s['events'].append({"ts":"2","actor":"a","key":"k2","tenant":"acme","signed":False,"replay":False,"overwrote":False,"grants_authority":False})
    s['containment']['halted']=False
    r=evaluate_poison_ir(s); assert r['verdict']=='COMPROMISED'
