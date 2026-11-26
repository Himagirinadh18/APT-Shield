"""Behavioural similarity against ILLUSTRATIVE campaign profiles. Not attribution."""
import math
import numpy as np
import torch
from app.ml.api_preprocessing import API_DB, TECH_NAMES, info
from app.ml.malware_classifier import embed_calls

DISCLAIMER = ("Behavioural similarity only. This is NOT confirmed attribution: many actors and commodity malware share "
              "techniques. Profiles are simplified/illustrative; verify against MITRE ATT&CK and vendor reporting.")

PROFILES = {
    "APT29-like profile": {"d": "Stealthy espionage tradecraft: injection, native API use, registry persistence, HTTPS C2.",
                           "t": ["T1055", "T1106", "T1547.001", "T1071.001", "T1134", "T1082"]},
    "Lazarus-like profile": {"d": "Dropper + service persistence, discovery, destructive/ransom-style impact.",
                             "t": ["T1105", "T1543.003", "T1070.004", "T1486", "T1082", "T1083"]},
    "APT28-like profile": {"d": "Keylogging, tool transfer, registry persistence and injection.",
                           "t": ["T1056.001", "T1071.001", "T1547.001", "T1105", "T1055", "T1083"]},
    "FIN7-like profile": {"d": "Financially motivated: keylogging, injection, service persistence, web C2.",
                          "t": ["T1056.001", "T1055", "T1543.003", "T1071.001", "T1105"]},
    "Turla-like profile": {"d": "Long-term implant: injection, registry modification, sandbox/debugger evasion.",
                           "t": ["T1055", "T1112", "T1547.001", "T1071.001", "T1497", "T1622"]},
}
_emb = {}


def _profile_embedding(name):
    if name not in _emb:
        calls = [a for t in PROFILES[name]["t"] for a, v in API_DB.items() if v[2] == t]
        _emb[name] = embed_calls(calls)
    return _emb[name]


def attribute(calls: list, embedding=None) -> list:
    obs = {}
    for a in set(calls):
        t = info(a)["technique"]
        if t:
            obs.setdefault(t, []).append(a)
    e = embed_calls(calls) if embedding is None else torch.tensor(embedding)
    res = []
    for name, p in PROFILES.items():
        pt = set(p["t"])
        shared = pt & set(obs)
        tech = len(shared) / math.sqrt(len(pt) * len(obs)) if obs else 0.0
        pe = _profile_embedding(name)
        emb = max(0.0, float(torch.nn.functional.cosine_similarity(e.float(), pe.float(), dim=0)))
        res.append({"campaign": name, "description": p["d"], "similarity": round(100 * (0.6 * tech + 0.4 * emb), 1),
                    "technique_score": round(100 * tech, 1), "embedding_score": round(100 * emb, 1),
                    "shared_techniques": [{"id": t, "name": TECH_NAMES.get(t, t), "observed_apis": sorted(obs[t])} for t in sorted(shared)],
                    "unmatched_profile_techniques": sorted(pt - shared),
                    "status": "behavioural similarity — not confirmed attribution"})
    return sorted(res, key=lambda r: -r["similarity"])
