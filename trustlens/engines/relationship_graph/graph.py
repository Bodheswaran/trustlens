"""Bounded epistemic relationship graph connecting v1/v2 entities."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from trustlens.core.schemas import Assessment, AssetType, EpistemicLabel

MAX_GRAPH_NODES = 100
MAX_GRAPH_EDGES = 200


@dataclass(frozen=True)
class GraphNode:
    id: str
    node_type: str
    label: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GraphEdge:
    source: str
    target: str
    relationship_type: str
    epistemic_label: EpistemicLabel
    provenance: str


@dataclass
class BoundedGraph:
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    truncated_nodes: int = 0
    truncated_edges: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [
                {
                    "id": n.id,
                    "node_type": n.node_type,
                    "label": n.label,
                    "metadata": n.metadata,
                }
                for n in self.nodes
            ],
            "edges": [
                {
                    "source": e.source,
                    "target": e.target,
                    "relationship_type": e.relationship_type,
                    "epistemic_label": e.epistemic_label.value,
                    "provenance": e.provenance,
                }
                for e in self.edges
            ],
            "limits": {"max_nodes": MAX_GRAPH_NODES, "max_edges": MAX_GRAPH_EDGES},
            "truncated": bool(self.truncated_nodes or self.truncated_edges),
            "truncated_nodes": self.truncated_nodes,
            "truncated_edges": self.truncated_edges,
        }


def build_relationship_graph(
    assessments: list[Assessment],
    *,
    max_nodes: int = MAX_GRAPH_NODES,
    max_edges: int = MAX_GRAPH_EDGES,
) -> BoundedGraph:
    """Build a bounded local graph with explicit observed|derived|hypothesized labels."""
    nodes_by_id: dict[str, GraphNode] = {}
    all_edges: list[GraphEdge] = []
    seen_edges: set[tuple[str, str, str, str]] = set()
    truncated_nodes = 0
    truncated_edges = 0

    def add_node(node_id: str, node_type: str, label: str, metadata: dict[str, Any] | None = None) -> bool:
        nonlocal truncated_nodes
        if node_id in nodes_by_id:
            return True
        if len(nodes_by_id) >= max_nodes:
            truncated_nodes += 1
            return False
        nodes_by_id[node_id] = GraphNode(
            id=node_id,
            node_type=node_type,
            label=label,
            metadata=metadata or {},
        )
        return True

    def add_edge(
        source: str,
        target: str,
        rel_type: str,
        label: EpistemicLabel,
        provenance: str,
    ) -> None:
        nonlocal truncated_edges
        if source not in nodes_by_id or target not in nodes_by_id:
            return
        sig = (source, target, rel_type, label.value)
        if sig in seen_edges:
            return
        if len(all_edges) >= max_edges:
            truncated_edges += 1
            return
        seen_edges.add(sig)
        all_edges.append(
            GraphEdge(
                source=source,
                target=target,
                relationship_type=rel_type,
                epistemic_label=label,
                provenance=provenance,
            )
        )

    for assessment in assessments:
        # 1. Explicit Relationship objects preserve their epistemic_label strictly
        asset_lookup = {str(a.id): a for a in assessment.assets}
        sbom_root_asset = next(
            (a for a in assessment.assets if a.asset_type == AssetType.FILE),
            None,
        )
        sbom_root_node = f"asset:{sbom_root_asset.id}" if sbom_root_asset else None
        if sbom_root_asset is not None and sbom_root_node is not None:
            add_node(
                sbom_root_node,
                sbom_root_asset.asset_type.value,
                sbom_root_asset.name,
                {"path": sbom_root_asset.path},
            )

        sbom_obs = next(
            (o for o in assessment.observations if o.observation_type == "sbom_parsed"),
            None,
        )
        sbom_comp_by_name: dict[str, str] = {}
        sbom_root_refs = set()
        if sbom_obs is not None:
            normalized = sbom_obs.normalized_value or {}
            sbom_root_refs = {
                str(ref)
                for ref in normalized.get("roots", [])
                if ref is not None
            }
        sbom_root_names = {
            str(component.get("name") or "")
            for component in ((sbom_obs.normalized_value or {}).get("components", []) if sbom_obs else [])
            if isinstance(component, dict) and str(component.get("ref_id") or component.get("bom-ref") or "") in sbom_root_refs
        }

        for a in assessment.assets:
            aid = f"asset:{a.id}"
            if a.asset_type == AssetType.SBOM_COMPONENT and sbom_root_node is not None:
                # Guarantee zero orphan SBOM component nodes under node/edge bounds.
                if aid not in nodes_by_id and (
                    len(nodes_by_id) >= max_nodes or len(all_edges) >= max_edges
                ):
                    if len(nodes_by_id) >= max_nodes:
                        truncated_nodes += 1
                    else:
                        truncated_edges += 1
                    continue
                component_metadata = {"path": a.path, **(a.metadata or {})}
                if a.name in sbom_root_names:
                    component_metadata["graph_role"] = "sbom_root_component"
                if not add_node(aid, a.asset_type.value, a.name, component_metadata):
                    continue
                sbom_comp_by_name.setdefault(a.name, aid)
                add_edge(
                    sbom_root_node,
                    aid,
                    "contains_component",
                    EpistemicLabel.OBSERVED,
                    f"obs:{sbom_obs.id}:sbom_components" if sbom_obs else f"assessment:{assessment.id}:sbom",
                )
            else:
                add_node(aid, a.asset_type.value, a.name, {"path": a.path})

            if a.hashes.sha256:
                hid = f"hash:{a.hashes.sha256[:16]}"
                if add_node(hid, "hash", f"sha256:{a.hashes.sha256[:12]}..."):
                    add_edge(
                        aid,
                        hid,
                        "has_sha256",
                        EpistemicLabel.OBSERVED,
                        f"assessment:{assessment.id}:hash",
                    )

            signer = (a.metadata or {}).get("signer_subject")
            if signer:
                pub_id = f"pub:{signer[:64]}"
                if add_node(pub_id, "publisher", str(signer)):
                    auth_status = (a.metadata or {}).get("authenticode_status")
                    # Verified signature is observed; unverified signer string is derived/hypothesized
                    lbl = (
                        EpistemicLabel.OBSERVED
                        if auth_status == "valid"
                        else EpistemicLabel.DERIVED
                    )
                    add_edge(
                        aid,
                        pub_id,
                        "signed_by",
                        lbl,
                        f"authenticode:{auth_status or 'unknown'}",
                    )

        for rel in assessment.relationships:
            src_key = f"asset:{rel.source_asset_id}"
            dst_key = f"asset:{rel.target_asset_id}"
            if src_key not in nodes_by_id and str(rel.source_asset_id) in asset_lookup:
                a = asset_lookup[str(rel.source_asset_id)]
                add_node(src_key, a.asset_type.value, a.name)
            if dst_key not in nodes_by_id and str(rel.target_asset_id) in asset_lookup:
                a = asset_lookup[str(rel.target_asset_id)]
                add_node(dst_key, a.asset_type.value, a.name)
            add_edge(
                src_key,
                dst_key,
                rel.relationship_type,
                rel.epistemic_label,
                rel.evidence_ref,
            )

        # 2. Process sockets & parent correlations from observations (strictly preserving epistemic honesty)
        for obs in assessment.observations:
            if obs.observation_type == "process_and_service_snapshot":
                procs = obs.normalized_value.get("processes", [])
                proc_by_pid = {p.get("pid"): p for p in procs if p.get("pid") is not None}
                for p in procs:
                    pid = p.get("pid")
                    pnode = f"proc:{p.get('identity_key', pid)}"
                    if not add_node(pnode, "process", f"{p.get('name')} ({pid})"):
                        continue
                    for sock in p.get("sockets", [])[:5]:
                        laddr = sock.get("laddr") or sock.get("raddr")
                        if not laddr:
                            continue
                        snode = f"socket:{laddr}"
                        if add_node(snode, "socket", str(laddr)):
                            add_edge(
                                pnode,
                                snode,
                                "owns_socket",
                                EpistemicLabel.OBSERVED,
                                f"obs:{obs.id}:socket",
                            )
                    ppid = p.get("ppid")
                    parent = proc_by_pid.get(ppid)
                    if parent and ppid not in (0, pid):
                        parent_node = f"proc:{parent.get('identity_key', ppid)}"
                        if add_node(parent_node, "process", f"{parent.get('name')} ({ppid})"):
                            p_start = str(p.get("start_time", ""))
                            par_start = str(parent.get("start_time", ""))
                            if par_start and p_start and par_start > p_start:
                                # PID reuse: only a hypothesized link, never observed
                                add_edge(
                                    parent_node,
                                    pnode,
                                    "reused_ppid_candidate",
                                    EpistemicLabel.HYPOTHESIZED,
                                    f"obs:{obs.id}:pid_reuse_detected",
                                )
                            else:
                                add_edge(
                                    parent_node,
                                    pnode,
                                    "spawned_process",
                                    EpistemicLabel.DERIVED,
                                    f"obs:{obs.id}:pid_start_time",
                                )

        # 2.5. SBOM dependency edges (observed) and CVE matches (derived)
        if sbom_obs is not None:
            nv = sbom_obs.normalized_value or {}
            comp_by_ref: dict[str, str] = {}
            for comp in nv.get("components") or []:
                if not isinstance(comp, dict):
                    continue
                cname = str(comp.get("name") or "")
                cref = str(comp.get("ref_id") or cname)
                if cname in sbom_comp_by_name and cref:
                    comp_by_ref[cref] = sbom_comp_by_name[cname]

            raw_edges = nv.get("edges") or {}
            if isinstance(raw_edges, dict):
                for src_ref, dst_refs in raw_edges.items():
                    src_node = comp_by_ref.get(str(src_ref)) or sbom_comp_by_name.get(str(src_ref))
                    if src_node is None and str(src_ref) == "SPDXRef-DOCUMENT":
                        src_node = sbom_root_node
                    if not src_node or not isinstance(dst_refs, list):
                        continue
                    for dst_ref in dst_refs:
                        dst_node = comp_by_ref.get(str(dst_ref)) or sbom_comp_by_name.get(str(dst_ref))
                        if dst_node and dst_node != src_node:
                            add_edge(
                                src_node,
                                dst_node,
                                "depends_on",
                                EpistemicLabel.OBSERVED,
                                f"obs:{sbom_obs.id}:sbom_dependencies",
                            )

            for match in nv.get("cve_matches") or []:
                if not isinstance(match, dict):
                    continue
                cve_id = str(match.get("cve_id") or "").strip()
                comp_name = str(match.get("component") or "")
                if not cve_id:
                    continue
                cnode = f"cve:{cve_id}"
                src_node = sbom_comp_by_name.get(comp_name) or sbom_root_node
                if src_node and add_node(
                    cnode,
                    "cve",
                    cve_id,
                    {"component": comp_name, "quality": match.get("quality")},
                ):
                    add_edge(
                        src_node,
                        cnode,
                        "matched_cve",
                        EpistemicLabel.DERIVED,
                        f"obs:{sbom_obs.id}:offline_cve_match",
                    )

        # 3. Findings & Rules (derived) + MotW / external domains
        for finding in assessment.findings:
            fnode = f"finding:{finding.id}"
            rnode = f"rule:{finding.rule_id}"
            add_node(fnode, "finding", finding.title, {"severity": finding.severity.value})
            add_node(rnode, "rule", finding.rule_id)
            add_edge(
                fnode,
                rnode,
                "matched_rule",
                EpistemicLabel.DERIVED,
                f"finding:{finding.id}:{finding.rule_id}",
            )
            if finding.asset_id is not None:
                anode = f"asset:{finding.asset_id}"
                if anode in nodes_by_id:
                    add_edge(
                        anode,
                        fnode,
                        "triggered_finding",
                        EpistemicLabel.DERIVED,
                        f"rule:{finding.rule_id}",
                    )
            for ev in finding.evidence:
                host_url = (ev.detail or {}).get("host_url")
                if host_url:
                    dnode = f"domain:{str(host_url)[:80]}"
                    if add_node(dnode, "domain_url", str(host_url)[:80]) and finding.asset_id:
                        add_edge(
                            f"asset:{finding.asset_id}",
                            dnode,
                            "origin_url",
                            EpistemicLabel.OBSERVED,
                            "Zone.Identifier",
                        )

    return BoundedGraph(
        nodes=list(nodes_by_id.values()),
        edges=all_edges,
        truncated_nodes=truncated_nodes,
        truncated_edges=truncated_edges,
    )
