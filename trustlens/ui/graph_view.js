/* Pure local SVG bounded relationship graph (<=100 nodes / <=200 edges, zero external CDNs) */
(function () {
  const ROOT_COLUMN_TYPES = new Set(["file", "folder", "endpoint_host"]);
  const MIDDLE_COLUMN_TYPES = new Set([
    "hash",
    "publisher",
    "domain_url",
    "sbom_component",
    "software_package",
    "process",
    "service",
    "startup_entry",
    "scheduled_task",
    "archive_entry",
    "url",
  ]);
  const RIGHT_COLUMN_TYPES = new Set(["finding", "cve", "socket", "network_port", "rule"]);

  const ASSET_TYPES = new Set([
    "file",
    "folder",
    "archive_entry",
    "process",
    "service",
    "startup_entry",
    "scheduled_task",
    "socket",
    "network_port",
    "sbom_component",
    "software_package",
    "endpoint_host",
    "url",
  ]);

  function normalizeNodeCategory(node) {
    const t = String(node.node_type || "").toLowerCase();
    if (t === "finding") return "finding";
    if (t === "cve") return "cve";
    if (t === "rule") return "rule";
    if (ASSET_TYPES.has(t)) return "asset";
    return "context";
  }

  function getSemanticColumn(node) {
    const t = String(node.node_type || "").toLowerCase();
    if (ROOT_COLUMN_TYPES.has(t) || t === "hash") return 0;
    if (RIGHT_COLUMN_TYPES.has(t)) return 3;
    if (t === "sbom_component" && node.metadata && node.metadata.graph_role === "sbom_root_component") return 1;
    return 2;
  }

  function wrapLabelLines(raw, maxLineLen, maxLines) {
    const text = String(raw || "").trim();
    if (!text) return [""];
    const words = text.split(/\s+/);
    const lines = [];
    let current = "";
    let wordIdx = 0;
    while (wordIdx < words.length) {
      const word = words[wordIdx];
      if (!current) {
        current = word;
        wordIdx += 1;
      } else if ((current + " " + word).length <= maxLineLen) {
        current += " " + word;
        wordIdx += 1;
      } else {
        lines.push(current);
        current = "";
        if (lines.length === maxLines - 1) break;
      }
    }
    if (current) {
      lines.push(current);
    } else if (wordIdx < words.length) {
      let tail = words.slice(wordIdx).join(" ");
      if (tail.length > maxLineLen) {
        tail = tail.slice(0, Math.max(4, maxLineLen - 3)).trimEnd() + "...";
      }
      lines.push(tail);
    }
    if (lines.length > maxLines) {
      const clipped = lines.slice(0, maxLines);
      const last = clipped[maxLines - 1];
      clipped[maxLines - 1] =
        last.length > maxLineLen - 3
          ? last.slice(0, Math.max(4, maxLineLen - 3)).trimEnd() + "..."
          : last + "...";
      return clipped;
    }
    return lines;
  }

  function computeThreeColumnLayout(nodes, edges, width) {
    const columns = [[], [], [], []];
    const nodeById = Object.fromEntries(nodes.map((n) => [n.id, n]));
    const neighbors = Object.fromEntries(nodes.map((n) => [n.id, new Set()]));

    edges.forEach((e) => {
      if (e.source === e.target || !nodeById[e.source] || !nodeById[e.target]) return;
      neighbors[e.source].add(e.target);
      neighbors[e.target].add(e.source);
    });

    nodes.forEach((n) => {
      columns[getSemanticColumn(n)].push(n.id);
    });

    // Assign initial deterministic order within each column and run neighbor barycenter passes.
    const rowIdx = {};
    columns.forEach((col) => {
      col.forEach((id, idx) => {
        rowIdx[id] = idx;
      });
    });

    for (let sweep = 0; sweep < 3; sweep += 1) {
      [1, 2, 3, 0].forEach((cIdx) => {
        const col = columns[cIdx];
        if (col.length <= 1) return;
        col.sort((a, b) => {
          const adjA = Array.from(neighbors[a]).filter((nid) => getSemanticColumn(nodeById[nid]) !== cIdx);
          const adjB = Array.from(neighbors[b]).filter((nid) => getSemanticColumn(nodeById[nid]) !== cIdx);
          const avgA =
            adjA.length > 0
              ? adjA.reduce((s, nid) => s + (rowIdx[nid] ?? 0), 0) / adjA.length
              : rowIdx[a];
          const avgB =
            adjB.length > 0
              ? adjB.reduce((s, nid) => s + (rowIdx[nid] ?? 0), 0) / adjB.length
              : rowIdx[b];
          return avgA - avgB || String(nodeById[a].label).localeCompare(String(nodeById[b].label));
        });
        col.forEach((id, idx) => {
          rowIdx[id] = idx;
        });
      });
    }

    const maxColCount = Math.max(1, ...columns.map((c) => c.length));
    const minRowSpacing = maxColCount <= 6 ? 104 : maxColCount <= 16 ? 72 : 52;
    const height = Math.max(360, Math.min(2800, maxColCount * minRowSpacing + 92));

    // Four semantic columns keep hashes and SBOM roots distinct from dependency paths.
    const colXs = [120, 365, 625, 880];
    const padTop = 62;
    const padBottom = 56;
    const usableH = Math.max(1, height - padTop - padBottom);

    const pos = {};
    columns.forEach((col, cIdx) => {
      const x = colXs[cIdx];
      col.forEach((id, rIdx) => {
        const y = padTop + ((rIdx + 0.5) / Math.max(1, col.length)) * usableH;
        pos[id] = { x, y, col: cIdx };
      });
    });

    return { pos, height };
  }

  function formatRelLabel(rel) {
    return String(rel || "");
  }

  function renderRelationshipGraph(container, graph) {
    if (!container) return;
    if (!graph || !graph.nodes || graph.nodes.length === 0) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No relationship nodes recorded for this view.";
      container.replaceChildren(p);
      return;
    }

    const nodes = graph.nodes.slice(0, 100);
    const edges = (graph.edges || []).slice(0, 200);
    const width = 960;
    const { pos, height } = computeThreeColumnLayout(nodes, edges, width);

    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.setAttribute("class", "relationship-graph-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Bounded epistemic relationship graph");

    const edgeColors = {
      observed: "#4d9ee8",
      derived: "#f08a3c",
      hypothesized: "#b18aff",
    };
    const edgeDash = {
      observed: "",
      derived: "6,4",
      hypothesized: "2,4",
    };

    const defs = document.createElementNS(svgNS, "defs");
    Object.entries(edgeColors).forEach(([kind, color]) => {
      const marker = document.createElementNS(svgNS, "marker");
      marker.setAttribute("id", `arrow-${kind}`);
      marker.setAttribute("viewBox", "0 0 10 10");
      marker.setAttribute("refX", "9");
      marker.setAttribute("refY", "5");
      marker.setAttribute("markerWidth", "6.5");
      marker.setAttribute("markerHeight", "6.5");
      marker.setAttribute("orient", "auto-start-reverse");
      const path = document.createElementNS(svgNS, "path");
      path.setAttribute("d", "M 0 1.5 L 9 5 L 0 8.5 z");
      path.setAttribute("fill", color);
      marker.appendChild(path);
      defs.appendChild(marker);
    });
    svg.appendChild(defs);

    const colHeaderGroup = document.createElementNS(svgNS, "g");
    [
      [120, "1. Artifact / Hash"],
      [365, "2. Root Component"],
      [625, "3. Dependencies"],
      [880, "4. Findings / CVEs"],
    ].forEach(([cx, title]) => {
      const htxt = document.createElementNS(svgNS, "text");
      htxt.setAttribute("x", String(cx));
      htxt.setAttribute("y", "24");
      htxt.setAttribute("text-anchor", "middle");
      htxt.setAttribute("class", "graph-col-header");
      htxt.textContent = title;
      colHeaderGroup.appendChild(htxt);
    });
    svg.appendChild(colHeaderGroup);

    const nodeById = Object.fromEntries(nodes.map((n) => [n.id, n]));
    const adjByNode = {};
    nodes.forEach((n) => {
      adjByNode[n.id] = new Set([n.id]);
    });
    edges.forEach((e) => {
      if (adjByNode[e.source]) adjByNode[e.source].add(e.target);
      if (adjByNode[e.target]) adjByNode[e.target].add(e.source);
    });

    const edgeGroup = document.createElementNS(svgNS, "g");
    const edgeLabelGroup = document.createElementNS(svgNS, "g");
    const nodeGroup = document.createElementNS(svgNS, "g");
    svg.append(edgeGroup, edgeLabelGroup, nodeGroup);

    const edgeRefs = [];
    const nodeRefs = [];
    let selectedItem = null;

    const inspector = document.createElement("div");
    inspector.className = "graph-inspector";
    inspector.setAttribute("aria-live", "polite");

    function renderDefaultInspector() {
      inspector.innerHTML = "";
      const span = document.createElement("span");
      span.className = "muted";
      span.textContent =
        "Columns read left to right (Artifact/Hash -> Root Component -> Dependencies -> Findings/CVEs). Click any node or edge for full details.";
      inspector.appendChild(span);
    }

    function showNodeDetails(node) {
      inspector.innerHTML = "";
      const head = document.createElement("div");
      head.className = "graph-inspector-head";

      const badge = document.createElement("span");
      const cat = normalizeNodeCategory(node);
      badge.className = `graph-type-badge badge-${cat}`;
      badge.textContent = String(node.node_type || "node").replace(/_/g, " ");

      const title = document.createElement("strong");
      title.className = "graph-inspector-title";
      title.textContent = String(node.label || node.id);
      head.append(badge, title);

      const sev = node.metadata && node.metadata.severity;
      if (sev) {
        const sevKey = String(sev).toLowerCase();
        const sevTone =
          sevKey === "critical" || sevKey === "high"
            ? "pill-red"
            : sevKey === "medium"
            ? "pill-amber"
            : sevKey === "low"
            ? "pill-blue"
            : "pill-slate";
        const sevBadge = document.createElement("span");
        sevBadge.className = `pill ${sevTone}`;
        sevBadge.textContent = `severity: ${sev}`;
        head.appendChild(sevBadge);
      }
      inspector.appendChild(head);

      const metaEntries = Object.entries(node.metadata || {}).filter(
        ([k, v]) => k !== "severity" && v !== null && v !== undefined && v !== ""
      );
      if (metaEntries.length > 0) {
        const metaLine = document.createElement("div");
        metaLine.className = "graph-inspector-meta muted";
        metaLine.textContent = metaEntries
          .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`)
          .join("  |  ");
        inspector.appendChild(metaLine);
      }

      const rels = edges.filter((e) => e.source === node.id || e.target === node.id);
      if (rels.length > 0) {
        const relList = document.createElement("div");
        relList.className = "graph-inspector-rels";
        rels.slice(0, 8).forEach((e) => {
          const otherId = e.source === node.id ? e.target : e.source;
          const other = nodeById[otherId];
          const arrow = e.source === node.id ? "->" : "<-";
          const chip = document.createElement("span");
          chip.className = `graph-rel-chip rel-${e.epistemic_label || "unknown"}`;
          chip.textContent = `${arrow} ${e.relationship_type} (${e.epistemic_label}): ${
            other ? other.label : otherId
          }`;
          relList.appendChild(chip);
        });
        inspector.appendChild(relList);
      }
    }

    function showEdgeDetails(edge) {
      inspector.innerHTML = "";
      const head = document.createElement("div");
      head.className = "graph-inspector-head";

      const badge = document.createElement("span");
      badge.className = `graph-rel-chip rel-${edge.epistemic_label || "unknown"}`;
      badge.textContent = String(edge.epistemic_label || "unknown").toUpperCase();

      const srcLabel = nodeById[edge.source] ? nodeById[edge.source].label : edge.source;
      const dstLabel = nodeById[edge.target] ? nodeById[edge.target].label : edge.target;
      const title = document.createElement("strong");
      title.className = "graph-inspector-title";
      title.textContent = `${srcLabel}  —[${edge.relationship_type} (${edge.epistemic_label})]→  ${dstLabel}`;
      head.append(badge, title);
      inspector.appendChild(head);

      if (edge.provenance) {
        const prov = document.createElement("div");
        prov.className = "graph-inspector-meta muted";
        prov.textContent = `Provenance: ${edge.provenance}`;
        inspector.appendChild(prov);
      }
    }

    function applyHighlight(focus) {
      if (!focus) {
        nodeRefs.forEach((r) => r.el.classList.remove("is-dimmed", "is-active"));
        edgeRefs.forEach((r) => {
          r.line.classList.remove("is-dimmed", "is-active");
          if (r.pillGroup) {
            r.pillGroup.classList.remove("is-dimmed", "is-highlighted");
          }
        });
        return;
      }

      if (focus.kind === "node") {
        const neighbors = adjByNode[focus.node.id] || new Set([focus.node.id]);
        nodeRefs.forEach((r) => {
          const isMatch = r.node.id === focus.node.id;
          const isNeighbor = neighbors.has(r.node.id);
          r.el.classList.toggle("is-active", isMatch);
          r.el.classList.toggle("is-dimmed", !isNeighbor);
        });
        edgeRefs.forEach((r) => {
          const connected = r.edge.source === focus.node.id || r.edge.target === focus.node.id;
          r.line.classList.toggle("is-active", connected);
          r.line.classList.toggle("is-dimmed", !connected);
          if (r.pillGroup) {
            r.pillGroup.classList.toggle("is-highlighted", connected);
            r.pillGroup.classList.toggle("is-dimmed", !connected);
          }
        });
      } else if (focus.kind === "edge") {
        const ends = new Set([focus.edge.source, focus.edge.target]);
        nodeRefs.forEach((r) => {
          const isEnd = ends.has(r.node.id);
          r.el.classList.toggle("is-active", isEnd);
          r.el.classList.toggle("is-dimmed", !isEnd);
        });
        edgeRefs.forEach((r) => {
          const isMatch = r.edge === focus.edge;
          r.line.classList.toggle("is-active", isMatch);
          r.line.classList.toggle("is-dimmed", !isMatch);
          if (r.pillGroup) {
            r.pillGroup.classList.toggle("is-highlighted", isMatch);
            r.pillGroup.classList.toggle("is-dimmed", !isMatch);
          }
        });
      }
    }

    renderDefaultInspector();

    const showAllEdgePills = edges.length <= 24;
    edges.forEach((e, idx) => {
      const p1 = pos[e.source];
      const p2 = pos[e.target];
      if (!p1 || !p2) return;

      const dx = p2.x - p1.x;
      const dy = p2.y - p1.y;
      const dist = Math.max(1, Math.hypot(dx, dy));
      const sameColumn = Math.abs(dx) < 8;
      const ep = edgeColors[e.epistemic_label] ? e.epistemic_label : "derived";

      let pathEl;
      let labelX;
      let labelY;

      if (sameColumn) {
        // Gentle right/left arc avoids running through other vertical column nodes.
        const curveSide = p1.col === 2 ? 72 : -72;
        const ctrlX = p1.x + curveSide;
        const ctrlY = (p1.y + p2.y) / 2;
        const startY = p1.y + (dy >= 0 ? 12 : -12);
        const endY = p2.y + (dy >= 0 ? -15 : 15);
        pathEl = document.createElementNS(svgNS, "path");
        pathEl.setAttribute(
          "d",
          `M ${p1.x.toFixed(1)} ${startY.toFixed(1)} Q ${ctrlX.toFixed(1)} ${ctrlY.toFixed(1)} ${p2.x.toFixed(1)} ${endY.toFixed(1)}`
        );
        labelX = 0.25 * p1.x + 0.5 * ctrlX + 0.25 * p2.x;
        labelY = ctrlY;
      } else {
        const padStart = 14;
        const padEnd = 16;
        const x1 = dist > padStart + padEnd ? p1.x + (dx / dist) * padStart : p1.x;
        const y1 = dist > padStart + padEnd ? p1.y + (dy / dist) * padStart : p1.y;
        const x2 = dist > padStart + padEnd ? p2.x - (dx / dist) * padEnd : p2.x;
        const y2 = dist > padStart + padEnd ? p2.y - (dy / dist) * padEnd : p2.y;
        pathEl = document.createElementNS(svgNS, "line");
        pathEl.setAttribute("x1", x1.toFixed(1));
        pathEl.setAttribute("y1", y1.toFixed(1));
        pathEl.setAttribute("x2", x2.toFixed(1));
        pathEl.setAttribute("y2", y2.toFixed(1));
        // Slight alternating offset along shared corridors keeps neighboring edge pills legible.
        const t = edges.length > 2 ? (idx % 2 === 0 ? 0.44 : 0.56) : 0.5;
        labelX = x1 + (x2 - x1) * t;
        labelY = y1 + (y2 - y1) * t - 2;
      }

      pathEl.setAttribute("fill", "none");
      pathEl.setAttribute("stroke", edgeColors[e.epistemic_label] || "#64748b");
      pathEl.setAttribute("stroke-width", "2");
      pathEl.setAttribute("class", `graph-edge edge-${e.epistemic_label || "unknown"}`);
      if (edgeColors[e.epistemic_label]) {
        pathEl.setAttribute("marker-end", `url(#arrow-${ep})`);
      }
      if (edgeDash[e.epistemic_label]) {
        pathEl.setAttribute("stroke-dasharray", edgeDash[e.epistemic_label]);
      }
      const title = document.createElementNS(svgNS, "title");
      title.textContent = `${formatRelLabel(e.relationship_type)} (${e.epistemic_label}) — ${e.provenance}`;
      pathEl.appendChild(title);

      const pillTextStr = `${formatRelLabel(e.relationship_type)} (${e.epistemic_label})`;
      const pillGroup = document.createElementNS(svgNS, "g");
      pillGroup.setAttribute(
        "class",
        `graph-edge-pill edge-pill-${e.epistemic_label || "unknown"}` +
          (showAllEdgePills ? "" : " is-hover-only")
      );
      const pillW = Math.max(82, pillTextStr.length * 6.2 + 16);
      const pillH = 18;
      const rect = document.createElementNS(svgNS, "rect");
      rect.setAttribute("x", (labelX - pillW / 2).toFixed(1));
      rect.setAttribute("y", (labelY - pillH / 2).toFixed(1));
      rect.setAttribute("width", pillW.toFixed(1));
      rect.setAttribute("height", String(pillH));
      rect.setAttribute("rx", "9");
      rect.setAttribute("class", "graph-edge-pill-bg");

      const ltext = document.createElementNS(svgNS, "text");
      ltext.setAttribute("x", labelX.toFixed(1));
      ltext.setAttribute("y", (labelY + 3.5).toFixed(1));
      ltext.setAttribute("text-anchor", "middle");
      ltext.setAttribute("class", "graph-edge-pill-text");
      ltext.textContent = pillTextStr;

      pillGroup.append(rect, ltext);
      edgeLabelGroup.appendChild(pillGroup);

      const ref = { edge: e, line: pathEl, pillGroup };
      edgeRefs.push(ref);

      const onHoverEdge = () => {
        if (!selectedItem) applyHighlight({ kind: "edge", edge: e });
      };
      const onLeaveEdge = () => {
        if (!selectedItem) applyHighlight(null);
      };
      const onClickEdge = (evt) => {
        evt.stopPropagation();
        selectedItem = selectedItem && selectedItem.edge === e ? null : { kind: "edge", edge: e };
        applyHighlight(selectedItem);
        if (selectedItem) showEdgeDetails(e);
        else renderDefaultInspector();
      };

      pathEl.addEventListener("mouseenter", onHoverEdge);
      pathEl.addEventListener("mouseleave", onLeaveEdge);
      pathEl.addEventListener("click", onClickEdge);
      pillGroup.addEventListener("mouseenter", onHoverEdge);
      pillGroup.addEventListener("mouseleave", onLeaveEdge);
      pillGroup.addEventListener("click", onClickEdge);

      edgeGroup.appendChild(pathEl);
    });

    nodes.forEach((n) => {
      const p = pos[n.id];
      const category = normalizeNodeCategory(n);
      const sev = String((n.metadata && n.metadata.severity) || "").toLowerCase();

      const g = document.createElementNS(svgNS, "g");
      g.setAttribute(
        "class",
        `graph-node-group node-cat-${category}` + (sev ? ` node-sev-${sev}` : "")
      );
      g.setAttribute("tabindex", "0");
      g.setAttribute("role", "button");
      g.setAttribute("aria-label", `${n.node_type}: ${n.label}`);

      const title = document.createElementNS(svgNS, "title");
      title.textContent = `${n.node_type}: ${n.label}`;
      g.appendChild(title);

      let shape;
      if (category === "rule") {
        shape = document.createElementNS(svgNS, "rect");
        shape.setAttribute("x", (p.x - 10).toFixed(1));
        shape.setAttribute("y", (p.y - 10).toFixed(1));
        shape.setAttribute("width", "20");
        shape.setAttribute("height", "20");
        shape.setAttribute("rx", "5");
      } else if (category === "finding" || category === "cve") {
        shape = document.createElementNS(svgNS, "polygon");
        const pts = [
          `${p.x.toFixed(1)},${(p.y - 11.5).toFixed(1)}`,
          `${(p.x + 11.5).toFixed(1)},${p.y.toFixed(1)}`,
          `${p.x.toFixed(1)},${(p.y + 11.5).toFixed(1)}`,
          `${(p.x - 11.5).toFixed(1)},${p.y.toFixed(1)}`,
        ].join(" ");
        shape.setAttribute("points", pts);
      } else {
        shape = document.createElementNS(svgNS, "circle");
        shape.setAttribute("cx", p.x.toFixed(1));
        shape.setAttribute("cy", p.y.toFixed(1));
        shape.setAttribute("r", category === "asset" ? "11.5" : "8.5");
      }
      shape.setAttribute("class", "graph-node");
      g.appendChild(shape);

      if (nodes.length <= 40) {
        const label = document.createElementNS(svgNS, "text");
        const lines = wrapLabelLines(n.label, 28, 2);
        let anchor = "middle";
        let lx = p.x;
        let ly = p.y - 18;

        if (p.col === 0) {
          anchor = "start";
          lx = p.x + 16;
          ly = p.y + (lines.length > 1 ? -3 : 4);
        } else if (p.col === 3) {
          anchor = "end";
          lx = p.x - 16;
          ly = p.y + (lines.length > 1 ? -3 : 4);
        } else {
          // Component and dependency labels sit above their node in separate columns.
          anchor = "middle";
          lx = p.x;
          ly = p.y - (lines.length > 1 ? 30 : 18);
        }

        const labelWidth = Math.min(224, Math.max(34, Math.max(...lines.map((line) => line.length)) * 6.7 + 16));
        const labelBg = document.createElementNS(svgNS, "rect");
        const bgX = anchor === "start" ? lx - 5 : anchor === "end" ? lx - labelWidth + 5 : lx - labelWidth / 2;
        labelBg.setAttribute("x", bgX.toFixed(1));
        labelBg.setAttribute("y", (ly - 11).toFixed(1));
        labelBg.setAttribute("width", labelWidth.toFixed(1));
        labelBg.setAttribute("height", (17 + (lines.length - 1) * 13.5).toFixed(1));
        labelBg.setAttribute("rx", "7");
        labelBg.setAttribute("class", "graph-node-label-bg");
        label.setAttribute("x", lx.toFixed(1));
        label.setAttribute("y", ly.toFixed(1));
        label.setAttribute("text-anchor", anchor);
        label.setAttribute("class", "graph-node-label");
        lines.forEach((lineText, li) => {
          const tspan = document.createElementNS(svgNS, "tspan");
          tspan.setAttribute("x", lx.toFixed(1));
          if (li > 0) tspan.setAttribute("dy", "13.5");
          tspan.textContent = lineText;
          label.appendChild(tspan);
        });
        g.append(labelBg, label);
      }

      const activateNode = () => {
        selectedItem =
          selectedItem && selectedItem.node === n ? null : { kind: "node", node: n };
        applyHighlight(selectedItem);
        if (selectedItem) showNodeDetails(n);
        else renderDefaultInspector();
      };

      g.addEventListener("mouseenter", () => {
        if (!selectedItem) applyHighlight({ kind: "node", node: n });
      });
      g.addEventListener("mouseleave", () => {
        if (!selectedItem) applyHighlight(null);
      });
      g.addEventListener("click", (evt) => {
        evt.stopPropagation();
        activateNode();
      });
      g.addEventListener("keydown", (evt) => {
        if (evt.key === "Enter" || evt.key === " ") {
          evt.preventDefault();
          activateNode();
        }
      });

      nodeRefs.push({ node: n, el: g });
      nodeGroup.appendChild(g);
    });

    svg.addEventListener("click", () => {
      if (selectedItem) {
        selectedItem = null;
        applyHighlight(null);
        renderDefaultInspector();
      }
    });

    const summary = document.createElement("p");
    summary.className = "muted graph-summary";
    summary.textContent =
      `Nodes: ${nodes.length} | Edges: ${edges.length}` +
      (graph.truncated ? ` (truncated: +${graph.truncated_nodes} nodes, +${graph.truncated_edges} edges)` : "") +
      (nodes.length > 40 ? " | Hover or click any node for its full label." : "");

    // Compact Legend bar in the graph header above the SVG canvas.
    const legend = document.createElement("div");
    legend.className = "graph-legend graph-legend-header";
    legend.setAttribute("aria-label", "Relationship evidence and node type legend");

    [
      ["observed", "Observed (solid)"],
      ["derived", "Derived (dashed)"],
      ["hypothesized", "Hypothesized (dotted)"],
    ].forEach(([kind, label]) => {
      const item = document.createElement("span");
      item.className = "graph-legend-item";
      const sample = document.createElement("i");
      sample.className = `graph-legend-line edge-${kind}`;
      sample.setAttribute("aria-hidden", "true");
      const text = document.createElement("span");
      text.textContent = label;
      item.append(sample, text);
      legend.appendChild(item);
    });

    [
      ["asset", "Asset / Component"],
      ["finding", "Finding / CVE"],
      ["rule", "Rule"],
    ].forEach(([cat, label]) => {
      const item = document.createElement("span");
      item.className = "graph-legend-item";
      const dot = document.createElement("i");
      dot.className = `graph-legend-node swatch-${cat}`;
      dot.setAttribute("aria-hidden", "true");
      const text = document.createElement("span");
      text.textContent = label;
      item.append(dot, text);
      legend.appendChild(item);
    });

    const svgWrap = document.createElement("div");
    svgWrap.className = "graph-svg-wrap";
    svgWrap.appendChild(svg);
    container.replaceChildren(legend, svgWrap, inspector, summary);
  }

  window.TrustLensGraphView = { render: renderRelationshipGraph };
})();
