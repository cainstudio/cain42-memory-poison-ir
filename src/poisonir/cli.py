from __future__ import annotations
import argparse, json
from .p04_rules import evaluate_poison_ir

def main(argv=None):
    p=argparse.ArgumentParser(prog='poisonir', description='CAIN-42 Memory Poison Incident Response evaluator')
    p.add_argument('sample')
    a=p.parse_args(argv)
    r=evaluate_poison_ir(json.loads(open(a.sample).read()))
    print(json.dumps(r,indent=2,ensure_ascii=False))
    return 0 if r['verdict'] in ('CLEAN','CONTAINED') else 2
if __name__=='__main__': raise SystemExit(main())
