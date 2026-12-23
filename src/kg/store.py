"""轻量内存图存储（仅依赖标准库），用于 M1 建图、M2 搜索与单元测试。

规模上万条边时仍足够；若后续需要更复杂的查询，可无痛替换为 Neo4j/NetworkX 适配层。
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Node:
    id: str
    type: str
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class Edge:
    source: str
    relation: str
    target: str
    attrs: dict[str, Any] = field(default_factory=dict)


class GraphStore:
    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self._out: dict[str, list[Edge]] = {}
        self._in: dict[str, list[Edge]] = {}

    # ------------------------------------------------------------------ 构建
    def add_node(self, node_id: str, node_type: str = "UNKNOWN", **attrs: Any) -> Node:
        node = self.nodes.get(node_id)
        if node is None:
            node = Node(id=node_id, type=node_type, attrs=dict(attrs))
            self.nodes[node_id] = node
            self._out.setdefault(node_id, [])
            self._in.setdefault(node_id, [])
        else:
            if node_type and node_type != "UNKNOWN":
                node.type = node_type
            node.attrs.update(attrs)
        return node

    def add_edge(self, src: str, relation: str, dst: str, **attrs: Any) -> Edge:
        # 参数命名为 src/dst，避免与属性名 attrs 中的 "source" 冲突
        if src not in self.nodes:
            raise KeyError(f"source 节点不存在: {src}")
        if dst not in self.nodes:
            raise KeyError(f"target 节点不存在: {dst}")
        for edge in self._out[src]:
            if edge.relation == relation and edge.target == dst:
                edge.attrs.update(attrs)
                return edge
        edge = Edge(source=src, relation=relation, target=dst, attrs=dict(attrs))
        self._out[src].append(edge)
        self._in[dst].append(edge)
        return edge

    # ------------------------------------------------------------------ 查询
    def has_node(self, node_id: str) -> bool:
        return node_id in self.nodes

    def out_edges(self, node_id: str, relation: str | None = None) -> list[Edge]:
        edges = self._out.get(node_id, [])
        return [e for e in edges if relation is None or e.relation == relation]

    def in_edges(self, node_id: str, relation: str | None = None) -> list[Edge]:
        edges = self._in.get(node_id, [])
        return [e for e in edges if relation is None or e.relation == relation]

    def out_neighbors(self, node_id: str, relation: str | None = None) -> list[tuple[str, Edge]]:
        return [(e.target, e) for e in self.out_edges(node_id, relation)]

    def in_neighbors(self, node_id: str, relation: str | None = None) -> list[tuple[str, Edge]]:
        return [(e.source, e) for e in self.in_edges(node_id, relation)]

    @property
    def num_nodes(self) -> int:
        return len(self.nodes)

    @property
    def num_edges(self) -> int:
        return sum(len(v) for v in self._out.values())

    def stats(self) -> dict[str, Any]:
        by_type: dict[str, int] = {}
        by_rel: dict[str, int] = {}
        for node in self.nodes.values():
            by_type[node.type] = by_type.get(node.type, 0) + 1
        for edges in self._out.values():
            for e in edges:
                by_rel[e.relation] = by_rel.get(e.relation, 0) + 1
        return {"nodes": self.num_nodes, "edges": self.num_edges, "by_node_type": by_type, "by_relation": by_rel}

    # ------------------------------------------------------------------ 序列化
    def to_dict(self) -> dict[str, Any]:
        edges = [e for edges in self._out.values() for e in edges]
        return {"nodes": [asdict(n) for n in self.nodes.values()], "edges": [asdict(e) for e in edges]}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "GraphStore":
        g = cls()
        for n in data.get("nodes", []):
            g.add_node(n["id"], n.get("type", "UNKNOWN"), **n.get("attrs", {}))
        for e in data.get("edges", []):
            g.add_edge(e["source"], e["relation"], e["target"], **e.get("attrs", {}))
        return g

    def save(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), ensure_ascii=False), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "GraphStore":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
