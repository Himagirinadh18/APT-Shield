"""API call sequence -> behaviour graph (nodes = distinct APIs, edges = observed transitions)."""
import math
from collections import Counter
from app.ml.api_preprocessing import CATEGORIES, info

FEAT_DIM = len(CATEGORIES) + 4


def build_graph(calls: list) -> dict:
    counts = Counter(calls)
    trans = Counter(zip(calls, calls[1:]))
    nodes = []
    for a in counts:
        i = info(a)
        nodes.append({"id": a, "label": a, "category": i["category"], "count": counts[a], "description": i["description"],
                      "technique": i["technique"], "weight": i["weight"], "suspicious": i["weight"] >= 3})
    edges = [{"source": s, "target": t, "weight": w} for (s, t), w in trans.items()]
    return {"nodes": nodes, "edges": edges}


def to_pyg(graph: dict):
    import torch
    from torch_geometric.data import Data
    idx = {n["id"]: i for i, n in enumerate(graph["nodes"])}
    n = max(len(idx), 1)
    outd, ind = Counter(), Counter()
    for e in graph["edges"]:
        outd[e["source"]] += 1
        ind[e["target"]] += 1
    rows = []
    for nd in graph["nodes"]:
        oh = [0.0] * len(CATEGORIES)
        oh[CATEGORIES.index(nd["category"])] = 1.0
        rows.append(oh + [math.log1p(nd["count"]) / 5, ind[nd["id"]] / n, outd[nd["id"]] / n, nd["weight"] / 5])
    x = torch.tensor(rows or [[0.0] * FEAT_DIM], dtype=torch.float)
    if graph["edges"]:
        ei = torch.tensor([[idx[e["source"]] for e in graph["edges"]], [idx[e["target"]] for e in graph["edges"]]], dtype=torch.long)
        ew = torch.tensor([math.log1p(e["weight"]) for e in graph["edges"]], dtype=torch.float)
    else:
        ei, ew = torch.zeros((2, 0), dtype=torch.long), torch.zeros(0)
    return Data(x=x, edge_index=ei, edge_weight=ew)
