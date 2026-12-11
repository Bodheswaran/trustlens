/* Local, keyboard-accessible seven-zone impact map with a compact device illustration. */
(function () {
  const ZONES = [
    { id: "identity_provenance", label: "Identity & origin", detail: "Publisher and source information checked for this assessment." },
    { id: "file_integrity", label: "Personal files", detail: "File integrity and possible changes to inspected items." },
    { id: "execution_code", label: "Software behavior", detail: "Potentially risky software capabilities represented in the checked scope." },
    { id: "persistence_startup", label: "Startup & persistence", detail: "Ways software could start again or remain present." },
    { id: "credentials_secrets", label: "Passwords, wallets & accounts", detail: "Potential access to stored passwords, wallets, account data, or other secrets." },
    { id: "network_exfiltration", label: "Network activity", detail: "Observed network connections and related indicators." },
    { id: "system_posture", label: "Security settings & system", detail: "Selected security settings and system posture checks." },
  ];
  const RANK = { info: 1, low: 2, medium: 3, high: 4, critical: 5 };
  const PALETTE = {
    none: { fill: "#f4f7fb", stroke: "#dbe4ef", dot: "#8594a8", text: "No flagged traits" },
    info: { fill: "#edf7ff", stroke: "#bdddf4", dot: "#317eae", text: "Informational note" },
    low: { fill: "#edf7ff", stroke: "#bdddf4", dot: "#317eae", text: "Informational note" },
    medium: { fill: "#fff7e8", stroke: "#f0d18f", dot: "#9a6200", text: "Review recommended" },
    high: { fill: "#fff0ee", stroke: "#e9b4ad", dot: "#a6342d", text: "Needs attention" },
    critical: { fill: "#fff0ee", stroke: "#e9b4ad", dot: "#a6342d", text: "Needs attention" },
  };

  function svgEl(name, attrs, text) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", name);
    Object.entries(attrs || {}).forEach(([key, value]) => node.setAttribute(key, String(value)));
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function renderImpactMap(container, findings) {
    if (!container) return;
    const zoneSeverity = {};
    (findings || []).forEach((finding) => {
      const severity = String(finding.severity || "info").toLowerCase();
      (finding.impact_zones || []).forEach((zoneId) => {
        if (!zoneSeverity[zoneId] || (RANK[severity] || 0) > (RANK[zoneSeverity[zoneId]] || 0)) {
          zoneSeverity[zoneId] = severity;
        }
      });
    });

    const svg = svgEl("svg", {
      viewBox: "0 0 700 338",
      class: "impact-map-svg",
      role: "group",
      "aria-label": "Interactive diagram of seven checked impact zones",
    });

    // Simple friendly device illustration. Colored points mirror the selectable zones.
    svg.appendChild(svgEl("rect", { x: 18, y: 61, width: 220, height: 164, rx: 15, class: "device-frame" }));
    svg.appendChild(svgEl("rect", { x: 29, y: 72, width: 198, height: 141, rx: 9, class: "device-screen" }));
    svg.appendChild(svgEl("path", { d: "M100 226v29m56-29v29M86 257h84", class: "device-stand" }));
    svg.appendChild(svgEl("rect", { x: 48, y: 89, width: 160, height: 26, rx: 8, class: "device-ui-bar" }));
    svg.appendChild(svgEl("circle", { cx: 63, cy: 102, r: 3, class: "device-ui-dot" }));
    svg.appendChild(svgEl("circle", { cx: 74, cy: 102, r: 3, class: "device-ui-dot" }));
    svg.appendChild(svgEl("circle", { cx: 85, cy: 102, r: 3, class: "device-ui-dot" }));
    svg.appendChild(svgEl("rect", { x: 49, y: 126, width: 72, height: 70, rx: 9, class: "device-ui-panel" }));
    svg.appendChild(svgEl("rect", { x: 130, y: 126, width: 77, height: 30, rx: 8, class: "device-ui-panel" }));
    svg.appendChild(svgEl("rect", { x: 130, y: 164, width: 77, height: 32, rx: 8, class: "device-ui-panel" }));
    const dotPoints = [
      [61, 141], [82, 141], [103, 141], [61, 174], [82, 174], [145, 141], [145, 179],
    ];
    ZONES.forEach((zone, index) => {
      const p = dotPoints[index];
      const color = PALETTE[zoneSeverity[zone.id] || "none"].dot;
      svg.appendChild(svgEl("circle", {
        cx: p[0], cy: p[1], r: 5.5, fill: color,
        class: `impact-screen-dot${zoneSeverity[zone.id] ? " has-finding" : ""}`,
        "data-zone-dot": zone.id,
      }));
    });
    svg.appendChild(svgEl("text", { x: 128, y: 286, "text-anchor": "middle", class: "device-caption" }, "LOCAL CHECKS · READ-ONLY"));

    const zoneGroups = [];
    ZONES.forEach((zone, index) => {
      const y = 20 + index * 43;
      const severity = zoneSeverity[zone.id] || "none";
      const colors = PALETTE[severity] || PALETTE.none;
      const group = svgEl("g", {
        class: "impact-zone",
        tabindex: "0",
        role: "button",
        "aria-pressed": "false",
        "aria-label": `${zone.label}: ${colors.text}. Select for details.`,
        "data-zone-id": zone.id,
      });
      group.appendChild(svgEl("rect", { x: 267, y, width: 416, height: 36, rx: 11, fill: colors.fill, stroke: colors.stroke, class: "impact-zone-bg" }));
      group.appendChild(svgEl("circle", { cx: 286, cy: y + 18, r: 5, fill: colors.dot, class: "impact-status-dot" }));
      group.appendChild(svgEl("text", { x: 301, y: y + 15, class: "impact-zone-label" }, zone.label));
      group.appendChild(svgEl("text", { x: 301, y: y + 29, class: "impact-zone-status" }, colors.text));
      const title = svgEl("title", {}, `${zone.label}: ${colors.text}. ${zone.detail}`);
      group.appendChild(title);
      const activate = () => {
        zoneGroups.forEach((entry) => {
          const selected = entry === group;
          entry.classList.toggle("is-selected", selected);
          entry.setAttribute("aria-pressed", selected ? "true" : "false");
        });
        svg.querySelectorAll("[data-zone-dot]").forEach((dot) => {
          dot.classList.toggle("is-selected", dot.getAttribute("data-zone-dot") === zone.id);
        });
        detail.textContent = `${zone.detail} Status: ${colors.text}.`;
      };
      group.addEventListener("click", activate);
      group.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          activate();
        }
      });
      group.addEventListener("pointerenter", () => svg.querySelector(`[data-zone-dot="${zone.id}"]`)?.classList.add("is-hovered"));
      group.addEventListener("pointerleave", () => svg.querySelector(`[data-zone-dot="${zone.id}"]`)?.classList.remove("is-hovered"));
      zoneGroups.push(group);
      svg.appendChild(group);
    });

    const detail = document.createElement("p");
    detail.className = "impact-zone-detail";
    detail.setAttribute("aria-live", "polite");
    detail.textContent = "Select an area to see what was checked there.";
    container.replaceChildren(svg, detail);
  }

  window.TrustLensImpactMap = { render: renderImpactMap };
})();
