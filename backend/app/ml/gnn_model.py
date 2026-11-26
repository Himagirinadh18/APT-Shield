import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import GCNConv, global_mean_pool, global_max_pool
from app.ml.graph_builder import FEAT_DIM


class BehaviorGNN(nn.Module):
    """2-layer GCN + mean/max readout -> graph embedding -> benign/malicious logits."""

    def __init__(self, hidden=32):
        super().__init__()
        self.c1 = GCNConv(FEAT_DIM, hidden)
        self.c2 = GCNConv(hidden, hidden)
        self.lin = nn.Linear(hidden * 2, hidden)
        self.out = nn.Linear(hidden, 2)

    def embed(self, x, edge_index, edge_weight, batch):
        x = F.relu(self.c1(x, edge_index, edge_weight))
        x = F.relu(self.c2(x, edge_index, edge_weight))
        g = torch.cat([global_mean_pool(x, batch), global_max_pool(x, batch)], dim=1)
        return F.relu(self.lin(g))

    def forward(self, x, edge_index, edge_weight, batch):
        h = self.embed(x, edge_index, edge_weight, batch)
        return self.out(F.dropout(h, 0.2, self.training))
