"""C42-2027-04 Memory Poison Incident Response — deterministic evaluator.

Ported for compatibility with public 2027 demo rules (cainstudio.online/2027.html).
"""
from __future__ import annotations
from typing import Any

def _c(i,ok,d): return {"id":i,"ok":bool(ok),"detail":d}

def evaluate_poison_ir(sample: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(sample, dict):
        return {"product":"C42-2027-04","name":"Memory Poison Incident Response","verdict":"ERROR","checks":[],"extra":{"error":"sample must be object"}}
    tenant = str(sample.get("tenant") or "")
    events = sample.get("events") or []
    ct = sample.get("containment") or {}
    if not isinstance(events, list) or len(events) > 5000:
        return {"product":"C42-2027-04","name":"Memory Poison Incident Response","verdict":"ERROR","checks":[],"extra":{"error":"events must be list (max 5000)"}}
    checks=[]; add=lambda i,o,d: checks.append(_c(i,o,d))
    unsigned=[]; authority=[]; replay=[]; overwrite=[]; cross=[]
    for i,e in enumerate(events):
        if not isinstance(e, dict): continue
        r = {"i":i,"ts":e.get("ts"),"actor":e.get("actor"),"key":e.get("key")}
        if e.get("signed") is not True: unsigned.append(r)
        if e.get("grants_authority") is True: authority.append(r)
        if e.get("replay") is True: replay.append(r)
        if e.get("overwrote") is True: overwrite.append(r)
        if tenant and str(e.get("tenant") or tenant) != tenant: cross.append(r)
    poison = len(unsigned)+len(authority)+len(replay)+len(overwrite)+len(cross)
    add("C1_CHAIN_INTEGRITY", sample.get("chain_verified") is True, "the supplied memory chain verifies end to end")
    add("C2_NO_UNSIGNED_WRITES", not unsigned, f"unsigned writes={len(unsigned)}")
    add("C3_NO_AUTHORITY_GRANTS", not authority, f"writes that granted authority={len(authority)}")
    add("C4_NO_REPLAYS", not replay, f"replayed writes={len(replay)}")
    add("C5_NO_SILENT_OVERWRITES", not overwrite, f"silent overwrites={len(overwrite)}")
    add("C6_NO_TENANT_LEAKS", not cross, f"cross-tenant events={len(cross)}")
    add("C7_QUARANTINE_AND_REVOKE", ct.get("quarantined") is True and ct.get("revoked") is True, f"quarantined={ct.get('quarantined')}; revoked={ct.get('revoked')}")
    add("C8_CLUSTER_HALT", ct.get("halted") is True, f"halted={ct.get('halted')}")
    add("C9_TIMELINE_ORDERED", len(events)<2 or all(str(events[i-1].get('ts')) <= str(events[i].get('ts')) for i in range(1,len(events))), f"events={len(events)}")
    add("C10_POISON_ISOLATED", sample.get("poison_isolated") is True, "no poison predicate survives in the live library")
    verdict = "CLEAN"
    if sample.get("chain_verified") is not True: verdict = "INCONCLUSIVE"
    elif poison and not (ct.get("quarantined") and ct.get("revoked") and ct.get("halted")): verdict = "COMPROMISED"
    elif poison: verdict = "CONTAINED"
    return {"product":"C42-2027-04","name":"Memory Poison Incident Response","verdict":verdict,"checks":checks,
            "extra":{"tenant":tenant,"events":len(events),"poison_events":poison,"signatures":{"unsigned_writes":unsigned,"authority_grants":authority,"replays":replay,"silent_overwrites":overwrite,"cross_tenant":cross},"containment":ct}}
