(function () {
  let sessionToken = "";
  let currentPayload = null;
  let lastSbomPayload = null;
  let activeCaseId = null;
  let activeLens = "download";
  let cachedHistoryItems = [];
  let revealObserver = null;
  let viewSwapTimer = 0;

  const SCOPE_HUMAN = {
    download_lens: "Download / File",
    document_lens: "Document",
    folder_lens: "Folder Triage",
    network_lens: "Network Posture",
    endpoint_posture: "Endpoint Posture",
    process_context: "Processes & Services",
    sbom_supply_chain: "SBOM Supply Chain",
    vulnerability_cve: "Offline CVE Match",
    artifact_basic: "Basic File Check",
  };

  const VERDICT_PILL_STYLE = {
    verified_source: { label: "Verified Source", cls: "pill-green" },
    no_known_threats: { label: "No Known Threats", cls: "pill-blue" },
    unverified: { label: "Review Recommended", cls: "pill-red" },
    cannot_inspect: { label: "Cannot Inspect", cls: "pill-amber" },
  };

  const COMPLIANCE_PILL_CLASS = {
    Supported: "pill-green",
    "Needs review": "pill-amber",
    "Gap observed": "pill-red",
    "Not assessed": "pill-slate",
    "Not applicable": "pill-slate",
  };

  const HOST_SCOPES = new Set(["network_lens", "endpoint_posture", "process_context"]);
  const HOST_LENSES = new Set(["network", "posture", "processes"]);

  const VERDICT_COPY_ARTIFACT = {
    verified_source: {
      label: "Verified Source",
      headline: "Publisher and integrity checks passed",
      text: "This item passed all applicable local checks. Remember: passing checks is a second opinion, not a guarantee of harmlessness.",
    },
    no_known_threats: {
      label: "No Known Threats Found",
      headline: "No known threats matched what was checked",
      text: "No threats or risky behaviors matched our offline checks, though origin could not be cryptographically verified.",
    },
    unverified: {
      label: "Unverified / Review Recommended",
      headline: "One or more checks failed or flagged risky traits",
      text: "Review the issues below before opening or trusting this item.",
    },
    cannot_inspect: {
      label: "Cannot Inspect",
      headline: "Item could not be inspected completely",
      text: "The item is encrypted, packed, oversized, or unreadable. Treat it with caution and verify its source directly.",
    },
  };

  const VERDICT_COPY_HOST = {
    verified_source: {
      label: "Verified Posture",
      headline: "Checked system and posture items passed",
      text: "All checked system and service settings passed our local baseline checks. Remember: this is a second opinion, not a guarantee.",
    },
    no_known_threats: {
      label: "No Known Issues Found",
      headline: "No risky system or network traits matched what was checked",
      text: "Checked system settings, processes, and sockets showed no flagged traits, though some internal OS details were not inspected.",
    },
    unverified: {
      label: "Review Recommended",
      headline: "System posture or active runtime traits need attention",
      text: "Review the host, service, or network findings below to confirm whether these settings and active programs are expected on this device.",
    },
    cannot_inspect: {
      label: "Partial Inspection",
      headline: "Some host checks could not be completed",
      text: "Restricted system permissions or platform limits prevented reading some host data. Review the unchecked areas below.",
    },
  };

  function getVerdictCopy(verdict, scope) {
    const table = HOST_SCOPES.has(scope) ? VERDICT_COPY_HOST : VERDICT_COPY_ARTIFACT;
    return table[verdict] || table.unverified;
  }

  function cleanBasename(pathOrWhere) {
    const raw = String(pathOrWhere || "").trim();
    if (!raw) return "Unknown item";
    const noParen = raw.replace(/\s*\(PID\s+\d+[^)]*\)\s*/gi, "").trim();
    const parts = noParen.split(/[\\/]/);
    return parts[parts.length - 1] || noParen;
  }

  function summarizeAffectedTarget(finding, scope) {
    const evList = finding.evidence || [];
    if (scope === "network_lens") {
      const labels = [];
      evList.forEach((ev) => {
        const d = ev.detail || {};
        const socks = d.sockets || d.sensitive_sockets || [];
        socks.forEach((s) => {
          const port = s.lport || (s.laddr ? String(s.laddr).split(":").pop() : "");
          const proc = s.proc_name || (s.exe_path ? cleanBasename(s.exe_path) : "");
          if (port && proc) labels.push(`Port ${port} (${proc})`);
          else if (port) labels.push(`Port ${port}`);
          else if (proc) labels.push(proc);
        });
        (d.fanout || []).forEach((item) => {
          if (Array.isArray(item) && item.length >= 3) {
            labels.push(`${item[2]} (${item[1]} connections)`);
          }
        });
      });
      if (labels.length > 0) {
        const uniq = Array.from(new Set(labels));
        return uniq.slice(0, 3).join(", ") + (uniq.length > 3 ? ` (+${uniq.length - 3} more)` : "");
      }
    }
    if (scope === "process_context" || scope === "endpoint_posture") {
      const w = String(finding.where || "");
      if (w.startsWith("Service:")) return w.replace("Service:", "Service ");
      if (w.includes(" -> ")) {
        return w.split(" -> ").map((p) => cleanBasename(p)).join(" → ");
      }
      return cleanBasename(w);
    }
    return cleanBasename(finding.where);
  }

  function groupFindingsForSimpleView(findings, scope) {
    const sevWeight = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
    const byRule = new Map();
    (findings || []).forEach((f) => {
      const key = f.rule_id || f.title;
      if (!byRule.has(key)) {
        byRule.set(key, {
          rule_id: key,
          title: f.title,
          severity: f.severity,
          userText: (f.why_it_matters && f.why_it_matters.user) || f.found,
          managerText: (f.why_it_matters && f.why_it_matters.manager) || f.found,
          technicalText: (f.why_it_matters && f.why_it_matters.technical) || f.found,
          whatToDo: f.what_to_do,
          items: [],
          targets: [],
        });
      }
      const grp = byRule.get(key);
      grp.items.push(f);
      if ((sevWeight[f.severity] || 0) > (sevWeight[grp.severity] || 0)) {
        grp.severity = f.severity;
      }
      const t = summarizeAffectedTarget(f, scope);
      if (t && !grp.targets.includes(t)) {
        grp.targets.push(t);
      }
    });

    return Array.from(byRule.values())
      .sort((a, b) => {
        const sd = (sevWeight[b.severity] || 0) - (sevWeight[a.severity] || 0);
        return sd !== 0 ? sd : b.items.length - a.items.length;
      })
      .slice(0, 3);
  }

  function humanizeNotCheckedFallback(key) {
    const raw = String(key || "");
    if (raw.startsWith("files_beyond_cap_")) {
      return `Files beyond the ${raw.replace("files_beyond_cap_", "")}-file quick-triage limit`;
    }
    return raw.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase());
  }

  function lensNeedsKind(lens) {
    if (lens === "folder") return "folder";
    if (lens === "download" || lens === "document") return "file";
    return "none";
  }

  function extractTokenFromHash() {
    const hash = window.location.hash || "";
    const match = hash.match(/token=([^&]+)/);
    if (match && match[1]) {
      sessionToken = decodeURIComponent(match[1]);
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, document.title, window.location.pathname);
      }
    }
    const banner = document.getElementById("token-banner");
    banner.classList.toggle("hidden", Boolean(sessionToken));
  }

  async function apiFetch(url, options) {
    const opts = Object.assign({}, options || {});
    const headers = Object.assign({}, opts.headers || {}, {
      "X-TrustLens-Token": sessionToken,
    });
    if (opts.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    opts.headers = headers;
    const resp = await fetch(url, opts);
    if (resp.status === 401) {
      document.getElementById("token-banner").classList.remove("hidden");
      throw new Error("Session token missing or invalid.");
    }
    if (!resp.ok) {
      const errBody = await resp.text();
      throw new Error(errBody || `HTTP ${resp.status}`);
    }
    return resp;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function updatePickerDisplay(path) {
    const clean = (path || "").trim();
    const input = document.getElementById("scan-path");
    if (input) input.value = clean;
    const titleEl = document.getElementById("selected-target-name");
    const subEl = document.getElementById("selected-target-path");
    if (!clean) {
      const kind = lensNeedsKind(activeLens);
      titleEl.textContent = kind === "folder" ? "No folder selected yet" : "No file selected yet";
      subEl.textContent =
        kind === "folder"
          ? 'Click "Choose Folder…" or double-click here to open the Explorer window'
          : 'Click "Choose File…" or double-click here to open the Explorer window';
    } else {
      const parts = clean.split(/[\\/]/);
      titleEl.textContent = parts[parts.length - 1] || clean;
      subEl.textContent = clean;
    }
  }

  function selectLens(lens) {
    activeLens = lens;
    document.querySelectorAll(".lens-tile").forEach((tile) => {
      tile.classList.toggle("active", tile.dataset.lens === lens);
    });
    const kind = lensNeedsKind(lens);
    const pickerZone = document.getElementById("picker-zone");
    const manualRow = document.getElementById("manual-path-row");
    const profileWrap = document.getElementById("profile-wrap");
    const badge = document.getElementById("picker-badge");
    const btn = document.getElementById("browse-target-btn");

    if (profileWrap) {
      profileWrap.classList.toggle("hidden", HOST_LENSES.has(lens));
    }

    if (kind === "none") {
      pickerZone.classList.add("hidden");
      manualRow.classList.add("hidden");
    } else {
      pickerZone.classList.remove("hidden");
      badge.textContent = kind === "folder" ? "FOLDER" : "FILE";
      btn.textContent = kind === "folder" ? "Choose Folder…" : "Choose File…";
      updatePickerDisplay(document.getElementById("scan-path").value);
    }
  }

  async function openNativePicker(kind, lens) {
    const resp = await apiFetch("/api/dialog/browse", {
      method: "POST",
      body: JSON.stringify({ kind, lens }),
    });
    const data = await resp.json();
    if (data && !data.cancelled && data.path) {
      return data.path;
    }
    return null;
  }

  function setScanningState(isScanning, message) {
    const overlay = document.getElementById("scanning-overlay");
    const headline = document.getElementById("scanning-headline");
    overlay.classList.toggle("hidden", !isScanning);
    overlay.classList.toggle("is-active", isScanning);
    document.getElementById("run-scan-btn").disabled = isScanning;
    if (message) headline.textContent = message;
  }

  function renderResult(payload) {
    currentPayload = payload;
    const a = payload.assessment;
    const traceCards = payload.trace_cards || [];

    const resultArea = document.getElementById("result-area");
    resultArea.classList.remove("hidden");
    document.getElementById("data-age-banner").textContent =
      `Offline ruleset v${a.ruleset_version} | Local intelligence age: ${a.data_age_days} day(s) | Read-only mode`;

    const verdictCard = document.getElementById("verdict-banner");
    verdictCard.className = `card glass-card verdict-card verdict-enter v-${a.verdict} sev-${a.severity}`;
    void verdictCard.offsetWidth;
    const info = getVerdictCopy(a.verdict, a.scope);
    document.getElementById("verdict-badge").textContent = info.label;
    document.getElementById("verdict-headline").textContent = info.headline;
    document.getElementById("verdict-plain-summary").textContent = info.text;
    document.getElementById("meta-line").textContent =
      `Target: ${a.target} | Urgency: ${a.severity}`;
    document.getElementById("permanent-disclaimer").textContent = a.disclaimer;

    window.TrustLensImpactMap.render(
      document.getElementById("impact-map-container"),
      a.findings
    );

    const top3Groups = groupFindingsForSimpleView(a.findings, a.scope);

    const issuesContainer = document.getElementById("top-issues-list");
    issuesContainer.replaceChildren();
    if (top3Groups.length === 0) {
      issuesContainer.appendChild(
        el("p", "muted", "No notable issues were flagged within the checked scope.")
      );
    } else {
      top3Groups.forEach((grp, idx) => {
        const box = el("div", "issue-item fade-in");
        box.style.animationDelay = `${idx * 65}ms`;
        const header = el("div", "issue-header");
        header.appendChild(el("strong", "", grp.title));
        if (grp.items.length > 1) {
          header.appendChild(el("span", "count-badge", `${grp.items.length}×`));
        }
        box.appendChild(header);
        const tablist = el("div", "issue-tabs");
        tablist.setAttribute("role", "tablist");
        tablist.setAttribute("aria-label", `Explanation for ${grp.title}`);
        const panel = el("div", "issue-tab-panel");
        panel.setAttribute("role", "tabpanel");
        panel.id = `issue-explanation-${idx}`;
        const tabButtons = ["Simple", "Manager", "Technical"].map((label, tabIndex) => {
          const button = el("button", "issue-tab", label);
          button.type = "button";
          button.id = `${panel.id}-tab-${tabIndex}`;
          button.setAttribute("aria-controls", panel.id);
          button.setAttribute("role", "tab");
          button.setAttribute("aria-selected", tabIndex === 0 ? "true" : "false");
          button.tabIndex = tabIndex === 0 ? 0 : -1;
          button.addEventListener("click", () => selectIssueExplanation(grp, panel, tabButtons, tabIndex));
          button.addEventListener("keydown", (event) => {
            if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
            event.preventDefault();
            const delta = event.key === "ArrowRight" ? 1 : -1;
            const next = (tabIndex + delta + tabButtons.length) % tabButtons.length;
            tabButtons[next].focus();
            selectIssueExplanation(grp, panel, tabButtons, next);
          });
          tablist.appendChild(button);
          return button;
        });
        selectIssueExplanation(grp, panel, tabButtons, 0);
        box.append(tablist, panel);
        issuesContainer.appendChild(box);
      });
    }

    const ncList = document.getElementById("simple-not-checked");
    ncList.replaceChildren();
    const notChecked = a.not_checked || [];
    const ncLabels = payload.not_checked_labels || {};
    if (notChecked.length === 0) {
      ncList.appendChild(el("li", "", "All planned local checks ran."));
    } else {
      notChecked.forEach((item) => {
        const plain = ncLabels[item] || humanizeNotCheckedFallback(item);
        ncList.appendChild(el("li", "", plain));
      });
    }

    // Technical View
    const cov = a.coverage || {};
    const perf = (cov.checks_passed || []).length + (cov.checks_failed || []).length;
    const total = perf + (cov.checks_not_performed || []).length;
    document.getElementById("tech-scores").textContent =
      `Verdict: ${a.verdict} | Severity: ${a.severity} | Confidence: ${a.confidence} | ` +
      `Modified Score: ${a.modified_score}/100 | Malicious Score: ${a.malicious_score}/100 | ` +
      `Checks Performed: ${perf}/${total}`;

    const gatesBody = document.getElementById("tech-gates-body");
    gatesBody.replaceChildren();
    (a.gate_results || []).forEach((g) => {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "", g.gate_id));
      tr.appendChild(el("td", "", g.name));
      tr.appendChild(el("td", "", g.status));
      tr.appendChild(el("td", "", g.reason || g.summary));
      gatesBody.appendChild(tr);
    });

    const traceBox = document.getElementById("tech-trace-cards");
    traceBox.replaceChildren();
    traceCards.forEach((c) => {
      const card = el("div", "issue-item");
      card.appendChild(el("strong", "", c.question));
      card.appendChild(el("p", "", c.answer_summary));
      const ul = document.createElement("ul");
      (c.details || []).forEach((d) => ul.appendChild(el("li", "muted", d)));
      card.appendChild(ul);
      traceBox.appendChild(card);
    });

    const storiesBox = document.getElementById("tech-stories");
    storiesBox.replaceChildren();
    if (!a.stories || a.stories.length === 0) {
      storiesBox.appendChild(el("p", "muted", "No multi-finding ATT&CK stories generated."));
    } else {
      a.stories.forEach((s) => {
        const card = el("div", "issue-item");
        card.appendChild(el("strong", "", `${s.title} (${s.severity})`));
        card.appendChild(el("p", "", s.narrative));
        card.appendChild(
          el("p", "muted", `ATT&CK IDs: ${(s.attack_ids || []).join(", ") || "None"}`)
        );
        storiesBox.appendChild(card);
      });
    }

    if (window.TrustLensGraphView) {
      window.TrustLensGraphView.render(
        document.getElementById("tech-graph-container"),
        payload.graph
      );
    }

    const techFindings = document.getElementById("tech-findings");
    techFindings.replaceChildren();
    (a.findings || []).forEach((f) => {
      const card = el("div", "issue-item");
      card.appendChild(el("strong", "", `[${f.rule_id} v${f.rule_version}] ${f.title}`));
      card.appendChild(el("p", "", f.found));
      card.appendChild(
        el(
          "p",
          "muted",
          `Where: ${f.where} | Modified: ${f.modified_score} | Malicious: ${f.malicious_score} | ATT&CK: ${(f.attack_ids || []).join(", ") || "None"}`
        )
      );
      if (f.evidence && f.evidence.length) {
        const evText = f.evidence
          .map((e) => `${e.source}${e.offset !== null && e.offset !== undefined ? `@${e.offset}` : ""}${e.snippet ? `: ${e.snippet}` : ""}`)
          .join(" | ");
        card.appendChild(el("p", "muted", `Evidence: ${evText}`));
      }
      techFindings.appendChild(card);
    });
    observeRevealElements(resultArea);
  }

  function selectIssueExplanation(group, panel, tabs, selectedIndex) {
    tabs.forEach((tab, index) => {
      tab.setAttribute("aria-selected", index === selectedIndex ? "true" : "false");
      tab.tabIndex = index === selectedIndex ? 0 : -1;
    });
    panel.setAttribute("aria-labelledby", tabs[selectedIndex].id);
    panel.replaceChildren();
    if (selectedIndex === 0) {
      panel.appendChild(el("p", "", group.userText));
      if (group.targets.length > 0) {
        const preview = group.targets.slice(0, 4).join(", ");
        const extra = group.targets.length > 4 ? ` (+${group.targets.length - 4} more)` : "";
        panel.appendChild(el("p", "muted", `Affected: ${preview}${extra}`));
      }
      panel.appendChild(el("p", "issue-next-step", `What you can do: ${group.whatToDo || "Review this item and confirm it is expected."}`));
    } else if (selectedIndex === 1) {
      panel.appendChild(el("p", "", group.managerText));
      panel.appendChild(el("p", "issue-next-step", `Suggested follow-up: ${group.whatToDo || "Review this finding with the responsible team."}`));
    } else {
      panel.appendChild(el("p", "", group.technicalText));
      const evidence = group.items.flatMap((item) => (item.evidence || []).map((ref) => {
        const offset = ref.offset === null || ref.offset === undefined ? "" : ` @${ref.offset}`;
        return `${ref.source || "evidence"}${offset}${ref.snippet ? ` — ${ref.snippet}` : ""}`;
      }));
      if (evidence.length) panel.appendChild(el("p", "muted issue-evidence", `Evidence: ${evidence.slice(0, 3).join(" · ")}`));
    }
  }

  async function runScan() {
    const lens = activeLens;
    const kind = lensNeedsKind(lens);
    let targetPath = document.getElementById("scan-path").value.trim();
    const profile = document.getElementById("scan-profile").value;
    const statusEl = document.getElementById("scan-status");

    if (kind !== "none" && !targetPath) {
      try {
        const chosen = await openNativePicker(kind, lens);
        if (!chosen) {
          statusEl.textContent = "Selection cancelled.";
          return;
        }
        targetPath = chosen;
        updatePickerDisplay(chosen);
      } catch (err) {
        statusEl.textContent = `Could not open picker: ${err.message}`;
        return;
      }
    }

    statusEl.textContent = "";
    setScanningState(true, "Inspecting locally with read-only checks…");
    try {
      const endpoint = `/api/scan/${lens}`;
      const body = kind === "none" ? null : JSON.stringify({ path: targetPath, purpose_profile: profile });
      const resp = await apiFetch(endpoint, { method: "POST", body });
      const payload = await resp.json();
      setScanningState(false);
      renderResult(payload);
      statusEl.textContent = "Inspection complete.";
    } catch (err) {
      setScanningState(false);
      statusEl.textContent = `Inspection error: ${err.message}`;
    }
  }

  function formatLocalTime(isoStr) {
    if (!isoStr) return "";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return String(isoStr);
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function renderHistoryRows(filterText) {
    const body = document.getElementById("history-body");
    if (!body) return;
    body.replaceChildren();
    const q = String(filterText || "").trim().toLowerCase();
    const filtered = cachedHistoryItems.filter((item) => {
      if (!q) return true;
      const scopeLabel = (SCOPE_HUMAN[item.scope] || item.scope || "").toLowerCase();
      const vObj = VERDICT_PILL_STYLE[item.verdict] || { label: item.verdict || "" };
      return (
        String(item.target || "").toLowerCase().includes(q) ||
        scopeLabel.includes(q) ||
        String(item.verdict || "").toLowerCase().includes(q) ||
        vObj.label.toLowerCase().includes(q) ||
        String(item.severity || "").toLowerCase().includes(q)
      );
    });

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = el("td", "muted", cachedHistoryItems.length ? "No matching scans." : "No scans recorded yet.");
      td.colSpan = 6;
      tr.appendChild(td);
      body.appendChild(tr);
      return;
    }

    filtered.forEach((item) => {
      const tr = document.createElement("tr");
      tr.title = "Double-click to open this inspection report";
      tr.addEventListener("dblclick", async () => {
        const r = await apiFetch(`/api/history/${item.id}`);
        renderResult(await r.json());
        switchTab("inspect");
      });
      tr.appendChild(el("td", "", formatLocalTime(item.completed_at)));
      tr.appendChild(el("td", "", SCOPE_HUMAN[item.scope] || item.scope));
      tr.appendChild(el("td", "", item.target));

      const vTd = document.createElement("td");
      const vInfo = VERDICT_PILL_STYLE[item.verdict] || { label: item.verdict, cls: "pill-slate" };
      vTd.appendChild(el("span", `status-pill ${vInfo.cls}`, vInfo.label));
      tr.appendChild(vTd);

      const sTd = document.createElement("td");
      const sevCls =
        item.severity === "critical" || item.severity === "high"
          ? "pill-red"
          : item.severity === "medium"
            ? "pill-amber"
            : "pill-slate";
      sTd.appendChild(el("span", `status-pill ${sevCls}`, item.severity));
      tr.appendChild(sTd);

      const actionsTd = document.createElement("td");
      const btnWrap = el("div", "row-actions");
      const viewBtn = el("button", "btn secondary compact", "Open");
      viewBtn.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        const r = await apiFetch(`/api/history/${item.id}`);
        renderResult(await r.json());
        switchTab("inspect");
      });
      const delBtn = el("button", "btn danger compact", "Delete");
      delBtn.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        await apiFetch(`/api/history/${item.id}`, { method: "DELETE" });
        loadHistory();
      });
      btnWrap.appendChild(viewBtn);
      btnWrap.appendChild(delBtn);
      actionsTd.appendChild(btnWrap);
      tr.appendChild(actionsTd);
      body.appendChild(tr);
    });
  }

  async function loadHistory() {
    try {
      const resp = await apiFetch("/api/history");
      const data = await resp.json();
      cachedHistoryItems = data.items || [];
      const filterInput = document.getElementById("history-filter-input");
      renderHistoryRows(filterInput ? filterInput.value : "");
    } catch (err) {
      const body = document.getElementById("history-body");
      if (body) {
        body.replaceChildren();
        const tr = document.createElement("tr");
        const td = el("td", "muted", err.message);
        td.colSpan = 6;
        tr.appendChild(td);
        body.appendChild(tr);
      }
    }
  }

  function renderSettingsCards(data) {
    const cardsBox = document.getElementById("settings-status-cards");
    if (!cardsBox) return;
    cardsBox.replaceChildren();

    const packs = (data.pack_status && data.pack_status.installed_packs) || [];
    const packNames = packs.length
      ? packs
          .map((p) => {
            const key = p.signer_key_id ? `key:${p.signer_key_id}` : "";
            const src = p.source ? `src:${p.source}` : "";
            const prov = [key, src].filter(Boolean).join(", ");
            return prov ? `${p.pack_id} v${p.pack_version} (${prov})` : `${p.pack_id} v${p.pack_version}`;
          })
          .join("; ")
      : "None installed";

    const items = [
      {
        label: "Execution Mode",
        value: data.offline_mode ? "100% Offline" : "Custom",
        sub: "Read-only local inspection",
      },
      {
        label: "Purpose Profile",
        value: String(data.purpose_profile || "utility").replace("_", " "),
        sub: "Default capability baseline",
      },
      {
        label: "Ruleset Version",
        value: `v${data.ruleset_version || "1.0.0"}`,
        sub: "Deterministic YAML + YARA-X",
      },
      {
        label: "Signed Packs",
        value: `${packs.length} active`,
        sub: packNames,
      },
    ];

    items.forEach((it) => {
      const card = el("div", "stat-card");
      card.appendChild(el("div", "stat-label", it.label));
      card.appendChild(el("div", "stat-value", it.value));
      card.appendChild(el("div", "stat-sub", it.sub));
      cardsBox.appendChild(card);
    });
  }

  async function loadSettings() {
    try {
      const resp = await apiFetch("/api/settings");
      const data = await resp.json();
      document.getElementById("settings-profile").value = data.purpose_profile || "utility";
      document.getElementById("scan-profile").value = data.purpose_profile || "utility";
      renderSettingsCards(data);
      document.getElementById("pack-status-box").textContent = JSON.stringify(data, null, 2);
      const isTech = Boolean(document.getElementById("technical-toggle").checked);
      const techWrap = document.getElementById("settings-tech-json-wrap");
      if (techWrap) techWrap.classList.toggle("hidden", !isTech);
    } catch (err) {
      document.getElementById("settings-status").textContent = err.message;
    }
  }

  function updateTabIndicator() {
    const nav = document.querySelector(".nav-tabs");
    const active = nav && nav.querySelector(".tab-btn.active");
    if (!nav || !active) return;
    nav.style.setProperty("--tab-left", `${active.offsetLeft}px`);
    nav.style.setProperty("--tab-width", `${active.offsetWidth}px`);
  }

  function observeRevealElements(root) {
    const scope = root || document;
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const candidates = [];
    if (scope.matches && scope.matches(".workspace-intro, .scan-panel, .tab-panel > .card, #verdict-banner, #simple-view > .card, #simple-view .issue-item")) {
      candidates.push(scope);
    }
    candidates.push(...scope.querySelectorAll(".workspace-intro, .scan-panel, .tab-panel > .card, #verdict-banner, #simple-view > .card, #simple-view .issue-item"));
    if (reduceMotion || !("IntersectionObserver" in window)) {
      candidates.forEach((item) => item.classList.add("reveal-visible"));
      return;
    }
    if (!revealObserver) {
      revealObserver = new IntersectionObserver((entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          entry.target.classList.add("reveal-visible");
          revealObserver.unobserve(entry.target);
        });
      }, { threshold: 0.08, rootMargin: "0px 0px -28px 0px" });
    }
    candidates.forEach((item, index) => {
      if (item.classList.contains("reveal-visible") || item.closest(".hidden")) return;
      item.classList.add("reveal-on-scroll");
      item.style.setProperty("--reveal-delay", `${Math.min(index % 4, 3) * 55}ms`);
      revealObserver.observe(item);
    });
  }

  function setupPointerInteractions() {
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const touchMode = window.matchMedia("(hover: none), (pointer: coarse)").matches;
    if (reduceMotion || touchMode) return;

    document.querySelectorAll(".workspace-intro, .card, .lens-tile").forEach((element) => {
      let frame = 0;
      let latestEvent = null;
      element.addEventListener("pointermove", (event) => {
        latestEvent = event;
        if (frame) return;
        frame = requestAnimationFrame(() => {
          frame = 0;
          if (!latestEvent) return;
          const rect = element.getBoundingClientRect();
          const x = (latestEvent.clientX - rect.left) / Math.max(1, rect.width);
          const y = (latestEvent.clientY - rect.top) / Math.max(1, rect.height);
          element.style.setProperty("--mx", `${(x * 100).toFixed(1)}%`);
          element.style.setProperty("--my", `${(y * 100).toFixed(1)}%`);
          if (element.classList.contains("lens-tile")) {
            element.style.setProperty("--tilt-x", `${((x - 0.5) * 5).toFixed(2)}deg`);
            element.style.setProperty("--tilt-y", `${((0.5 - y) * 5).toFixed(2)}deg`);
          }
          if (element.classList.contains("workspace-intro")) {
            element.style.setProperty("--parallax-x", `${((x - 0.5) * 12).toFixed(1)}px`);
            element.style.setProperty("--parallax-y", `${((y - 0.5) * 10).toFixed(1)}px`);
          }
          latestEvent = null;
        });
      });
      element.addEventListener("pointerleave", () => {
        if (frame) cancelAnimationFrame(frame);
        frame = 0;
        latestEvent = null;
        element.style.setProperty("--tilt-x", "0deg");
        element.style.setProperty("--tilt-y", "0deg");
        element.style.setProperty("--parallax-x", "0px");
        element.style.setProperty("--parallax-y", "0px");
      });
    });

    document.querySelectorAll(".btn.primary").forEach((button) => {
      button.addEventListener("pointermove", (event) => {
        const rect = button.getBoundingClientRect();
        button.style.setProperty("--mag-x", `${((event.clientX - rect.left - rect.width / 2) * 0.08).toFixed(1)}px`);
        button.style.setProperty("--mag-y", `${((event.clientY - rect.top - rect.height / 2) * 0.08).toFixed(1)}px`);
      });
      button.addEventListener("pointerleave", () => {
        button.style.setProperty("--mag-x", "0px");
        button.style.setProperty("--mag-y", "0px");
      });
    });
  }

  function setupDropFeedback() {
    const zone = document.getElementById("picker-zone");
    if (!zone) return;
    ["dragenter", "dragover"].forEach((eventName) => zone.addEventListener(eventName, (event) => {
      event.preventDefault();
      zone.classList.add("is-dragover");
    }));
    ["dragleave", "dragend"].forEach((eventName) => zone.addEventListener(eventName, () => {
      zone.classList.remove("is-dragover");
    }));
    zone.addEventListener("drop", (event) => {
      event.preventDefault();
      zone.classList.remove("is-dragover");
      if (!event.dataTransfer || !event.dataTransfer.files.length) return;
      zone.classList.remove("drop-confirmed");
      void zone.offsetWidth;
      zone.classList.add("drop-confirmed");
      const status = document.getElementById("scan-status");
      status.textContent = "For privacy, the browser does not share the dropped file’s local path. Use Choose File to inspect it.";
      window.setTimeout(() => zone.classList.remove("drop-confirmed"), 850);
    });
  }

  function setupTapAndRippleFeedback() {
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    document.querySelectorAll(".lens-tile, .btn").forEach((element) => {
      element.addEventListener("pointerdown", (event) => {
        element.classList.add("tap-feedback");
        window.setTimeout(() => element.classList.remove("tap-feedback"), 420);
        if (reduceMotion || !element.classList.contains("btn")) return;
        const rect = element.getBoundingClientRect();
        const ripple = document.createElement("span");
        ripple.className = "click-ripple";
        ripple.style.left = `${event.clientX - rect.left}px`;
        ripple.style.top = `${event.clientY - rect.top}px`;
        element.appendChild(ripple);
        window.setTimeout(() => ripple.remove(), 650);
      });
    });
  }

  function setViewMode(isTechnical) {
    const show = document.getElementById(isTechnical ? "technical-view" : "simple-view");
    const hide = document.getElementById(isTechnical ? "simple-view" : "technical-view");
    window.clearTimeout(viewSwapTimer);
    show.classList.remove("hidden", "view-exit", "view-visible");
    show.classList.add("view-enter");
    requestAnimationFrame(() => {
      show.classList.remove("view-enter");
      show.classList.add("view-visible");
    });
    hide.classList.remove("view-visible");
    hide.classList.add("view-exit");
    viewSwapTimer = window.setTimeout(() => {
      if (hide.classList.contains("view-exit")) hide.classList.add("hidden");
      hide.classList.remove("view-exit");
    }, 190);
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tabName);
      if (b.dataset.tab === tabName) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tabName}`);
    });
    updateTabIndicator();
    observeRevealElements(document.getElementById(`tab-${tabName}`));
    if (tabName === "history") loadHistory();
    if (tabName === "settings") loadSettings();
    if (tabName === "cases") loadCases();
    if (tabName === "compliance") loadCompliance();
  }

  async function loadCompliance() {
    const tbody = document.getElementById("compliance-body");
    if (!tbody) return;
    tbody.replaceChildren();
    try {
      const resp = await apiFetch("/api/compliance/map", {
        method: "POST",
        body: JSON.stringify({ assessment_ids: [] }),
      });
      const data = await resp.json();
      document.getElementById("compliance-disclaimer").textContent = data.disclaimer;
      Object.entries(data.frameworks || {}).forEach(([fwName, fw]) => {
        const fwDisplay = `${fw.display_name || fwName} ${fw.version ? "v" + fw.version : ""}`.trim();
        (fw.controls || []).forEach((c) => {
          const tr = document.createElement("tr");
          tr.appendChild(el("td", "", fwDisplay));
          tr.appendChild(el("td", "", c.control_id));
          tr.appendChild(el("td", "", c.title));
          const stTd = document.createElement("td");
          const pillCls = COMPLIANCE_PILL_CLASS[c.status] || "pill-slate";
          stTd.appendChild(el("span", `status-pill ${pillCls}`, c.status));
          tr.appendChild(stTd);
          tr.appendChild(el("td", "", c.rationale));
          tbody.appendChild(tr);
        });
      });
    } catch (err) {
      const tr = document.createElement("tr");
      const td = el("td", "muted", err.message);
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
  }

  async function loadCases() {
    const listBox = document.getElementById("cases-list");
    const emptyGuide = document.getElementById("cases-empty-guide");
    if (!listBox) return;
    listBox.replaceChildren();
    try {
      const resp = await apiFetch("/api/cases");
      const data = await resp.json();
      const items = data.items || [];
      if (emptyGuide) emptyGuide.classList.toggle("hidden", items.length > 0);
      items.forEach((c) => {
        const row = el("div", "issue-item row-between");
        row.title = "Double-click to open case details";
        row.addEventListener("dblclick", () => openCaseDetail(c.id));
        row.appendChild(el("strong", "", `${c.title} (${(c.assessment_ids || []).length} scans)`));
        const openBtn = el("button", "btn secondary", "Open Case");
        openBtn.addEventListener("click", () => openCaseDetail(c.id));
        row.appendChild(openBtn);
        listBox.appendChild(row);
      });
    } catch (err) {
      if (emptyGuide) emptyGuide.classList.add("hidden");
      listBox.textContent = err.message;
    }
  }

  async function openCaseDetail(caseId) {
    activeCaseId = caseId;
    const resp = await apiFetch(`/api/cases/${caseId}`);
    const data = await resp.json();
    document.getElementById("case-detail").classList.remove("hidden");
    document.getElementById("case-detail-title").textContent = data.case.title;
    const tl = document.getElementById("case-timeline-view");
    tl.replaceChildren();
    ((data.timeline && data.timeline.diffs) || []).forEach((d) => {
      tl.appendChild(
        el(
          "div",
          "issue-item",
          `${d.verdict_transition} | New: ${d.new_findings.length} | Absent: ${d.absent_from_current_scan.length} (complete=${d.collection_complete})`
        )
      );
    });
    if (window.TrustLensGraphView) {
      window.TrustLensGraphView.render(document.getElementById("case-graph-view"), data.graph);
    }
  }

  async function exportReport(format) {
    if (!currentPayload || !currentPayload.assessment) return;
    const id = currentPayload.assessment.id;
    const resp = await apiFetch(`/api/report/${id}?format=${format}`);
    const blob = new Blob([await resp.text()], {
      type: format === "json" ? "application/json" : "text/html",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `trustlens-report-${id}.${format}`;
    link.click();
    URL.revokeObjectURL(url);
  }

  document.addEventListener("DOMContentLoaded", () => {
    extractTokenFromHash();
    selectLens("download");
    document.getElementById("simple-view").classList.add("view-transition", "view-visible");
    document.getElementById("technical-view").classList.add("view-transition");
    document.getElementById("scan-status").setAttribute("role", "status");
    document.getElementById("scan-status").setAttribute("aria-live", "polite");
    setupPointerInteractions();
    setupTapAndRippleFeedback();
    setupDropFeedback();
    observeRevealElements(document);
    updateTabIndicator();
    window.addEventListener("resize", updateTabIndicator, { passive: true });
    document.getElementById("simple-view").classList.add("view-transition", "view-visible");
    document.getElementById("technical-view").classList.add("view-transition");
    document.getElementById("scan-status").setAttribute("role", "status");
    document.getElementById("scan-status").setAttribute("aria-live", "polite");
    setupPointerInteractions();
    setupTapAndRippleFeedback();
    setupDropFeedback();
    observeRevealElements(document);
    updateTabIndicator();
    window.addEventListener("resize", updateTabIndicator, { passive: true });

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Lens tiles: click to select, double-click to pick/launch immediately
    document.querySelectorAll(".lens-tile").forEach((tile) => {
      tile.addEventListener("click", () => selectLens(tile.dataset.lens));
      tile.addEventListener("dblclick", async () => {
        const lens = tile.dataset.lens;
        selectLens(lens);
        const kind = lensNeedsKind(lens);
        if (kind !== "none") {
          const chosen = await openNativePicker(kind, lens);
          if (!chosen) return;
          updatePickerDisplay(chosen);
        }
        runScan();
      });
    });

    // Browse button & double-click picker zone
    document.getElementById("browse-target-btn").addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const kind = lensNeedsKind(activeLens);
      if (kind === "none") return;
      try {
        const chosen = await openNativePicker(kind, activeLens);
        if (chosen) updatePickerDisplay(chosen);
      } catch (err) {
        document.getElementById("scan-status").textContent = err.message;
      }
    });

    document.getElementById("picker-zone").addEventListener("dblclick", async () => {
      const kind = lensNeedsKind(activeLens);
      if (kind === "none") return;
      try {
        const chosen = await openNativePicker(kind, activeLens);
        if (chosen) {
          updatePickerDisplay(chosen);
          runScan();
        }
      } catch (err) {
        document.getElementById("scan-status").textContent = err.message;
      }
    });

    document.getElementById("toggle-manual-path-btn").addEventListener("click", (ev) => {
      ev.stopPropagation();
      document.getElementById("manual-path-row").classList.toggle("hidden");
    });

    document.getElementById("scan-path").addEventListener("input", (ev) => {
      updatePickerDisplay(ev.target.value);
    });

    document.getElementById("technical-toggle").addEventListener("change", (ev) => {
      const isTech = Boolean(ev.target.checked);
      setViewMode(isTech);
      const techWrap = document.getElementById("settings-tech-json-wrap");
      if (techWrap) techWrap.classList.toggle("hidden", !isTech);
      if (lastSbomPayload) renderSbomInventory(lastSbomPayload);
    });

    document.getElementById("save-token-btn").addEventListener("click", () => {
      sessionToken = document.getElementById("manual-token-input").value.trim();
      if (sessionToken) {
        document.getElementById("token-banner").classList.add("hidden");
      }
    });

    document.getElementById("run-scan-btn").addEventListener("click", runScan);
    document.getElementById("refresh-history-btn").addEventListener("click", loadHistory);
    const historyFilter = document.getElementById("history-filter-input");
    if (historyFilter) {
      historyFilter.addEventListener("input", (ev) => renderHistoryRows(ev.target.value));
    }
    document.getElementById("clear-history-btn").addEventListener("click", async () => {
      await apiFetch("/api/history", { method: "DELETE" });
      loadHistory();
    });
    document.getElementById("save-settings-btn").addEventListener("click", async () => {
      const profile = document.getElementById("settings-profile").value;
      await apiFetch("/api/settings", {
        method: "PUT",
        body: JSON.stringify({ purpose_profile: profile }),
      });
      document.getElementById("settings-status").textContent = "Settings saved locally.";
      loadSettings();
    });
    const importPackBtn = document.getElementById("import-pack-btn");
    if (importPackBtn) {
      importPackBtn.addEventListener("click", async () => {
        const st = document.getElementById("settings-status");
        try {
          const chosen = await openNativePicker("file", "pack");
          if (!chosen) return;
          st.textContent = "Verifying Ed25519 signature and importing pack...";
          const resp = await apiFetch("/api/packs/import", {
            method: "POST",
            body: JSON.stringify({ path: chosen }),
          });
          const res = await resp.json();
          st.textContent = `Imported signed pack ${res.pack_id} v${res.pack_version}.`;
          loadSettings();
        } catch (err) {
          st.textContent = `Pack import failed: ${err.message}`;
        }
      });
    }
    document.getElementById("export-html-btn").addEventListener("click", () => exportReport("html"));
    document.getElementById("export-json-btn").addEventListener("click", () => exportReport("json"));

    const createCaseBtn = document.getElementById("create-case-btn");
    if (createCaseBtn) {
      createCaseBtn.addEventListener("click", async () => {
        const title = document.getElementById("case-title-input").value.trim();
        const desc = document.getElementById("case-desc-input").value.trim();
        if (!title) return;
        const ids = currentPayload && currentPayload.assessment ? [currentPayload.assessment.id] : [];
        await apiFetch("/api/cases", {
          method: "POST",
          body: JSON.stringify({ title, description: desc, assessment_ids: ids }),
        });
        loadCases();
      });
    }
    const addNoteBtn = document.getElementById("add-case-note-btn");
    if (addNoteBtn) {
      addNoteBtn.addEventListener("click", async () => {
        if (!activeCaseId) return;
        const body = document.getElementById("case-note-input").value.trim();
        if (!body) return;
        await apiFetch(`/api/cases/${activeCaseId}/notes`, {
          method: "POST",
          body: JSON.stringify({ body }),
        });
        openCaseDetail(activeCaseId);
      });
    }
    const expCaseHtml = document.getElementById("export-case-html-btn");
    if (expCaseHtml) {
      expCaseHtml.addEventListener("click", async () => {
        if (!activeCaseId) return;
        const r = await apiFetch(`/api/cases/${activeCaseId}/dossier?format=html`);
        const blob = new Blob([await r.text()], { type: "text/html" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `trustlens-case-${activeCaseId}.html`;
        a.click();
        URL.revokeObjectURL(url);
      });
    }
    const expCaseJson = document.getElementById("export-case-json-btn");
    if (expCaseJson) {
      expCaseJson.addEventListener("click", async () => {
        if (!activeCaseId) return;
        const r = await apiFetch(`/api/cases/${activeCaseId}/dossier?format=json`);
        const blob = new Blob([await r.text()], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `trustlens-case-${activeCaseId}.json`;
        a.click();
        URL.revokeObjectURL(url);
      });
    }

    // SBOM native picker + double-click to choose & analyze
    const browseSbomBtn = document.getElementById("browse-sbom-btn");
    const sbomZone = document.getElementById("sbom-picker-zone");
    function humanizeSbomMatchStatus(rawStatus, isTech) {
      const st = String(rawStatus || "");
      if (isTech) return st || "not_checked";
      if (!st || st.startsWith("not_checked")) {
        return "Not checked (no CVE pack loaded)";
      }
      if (st === "no_known_cve_match") {
        return "No known CVE match";
      }
      if (st === "insufficient_data") {
        return "Insufficient version metadata";
      }
      return st;
    }

    function formatSbomStatusLine(data, isTech) {
      const a = data.assessment || {};
      if (isTech) return a.summary || "";
      if (a.verdict === "cannot_inspect") {
        return "Could not inspect this SBOM file. Check that it is a valid SPDX or CycloneDX JSON file within size limits.";
      }
      const obs = ((a.observations || [])[0]) || {};
      const nv = obs.normalized_value || {};
      const fmt = nv.sbom_format || "SBOM";
      const cnt = Number(nv.component_count || 0);
      const vObj = VERDICT_PILL_STYLE[a.verdict] || { label: "Review complete" };
      return `Analyzed ${fmt} SBOM (${cnt} component${cnt === 1 ? "" : "s"}): ${vObj.label}.`;
    }

    function renderSbomInventory(data) {
      lastSbomPayload = data;
      const isTech = Boolean(document.getElementById("technical-toggle").checked);
      const stEl = document.getElementById("sbom-status");
      if (stEl) stEl.textContent = formatSbomStatusLine(data, isTech);

      const compBox = document.getElementById("sbom-components-box");
      const warnBox = document.getElementById("sbom-cve-warning");
      const provEl = document.getElementById("sbom-pack-provenance");
      if (!compBox) return;
      compBox.replaceChildren();

      const a = data.assessment || {};
      const obs = ((a.observations || [])[0]) || {};
      const nv = obs.normalized_value || {};
      const items = nv.structured_components || [];
      const cveLoaded = Number(nv.cve_packs_loaded || 0);
      const activePack = nv.active_cve_pack || null;
      const parseFailed = a.verdict === "cannot_inspect" || items.length === 0;

      if (provEl) {
        if (activePack && activePack.pack_id && !parseFailed) {
          const age = Number(activePack.age_days ?? a.data_age_days ?? 0);
          provEl.textContent = `Offline CVE matching pack: ${activePack.pack_id} v${activePack.pack_version} (data age: ${age} day${age === 1 ? "" : "s"})`;
          provEl.classList.remove("hidden");
        } else {
          provEl.textContent = "";
          provEl.classList.add("hidden");
        }
      }

      if (warnBox) {
        warnBox.classList.toggle("hidden", parseFailed || cveLoaded > 0);
      }

      if (items.length === 0) {
        if (a.verdict !== "cannot_inspect") {
          compBox.appendChild(el("p", "muted", "No components found in this SBOM."));
        }
        return;
      }
      const table = document.createElement("table");
      table.className = "data-table";
      const thead = document.createElement("thead");
      const htr = document.createElement("tr");
      ["Component", "Version", "License", "PURL", "CVE Status"].forEach((col) =>
        htr.appendChild(el("th", "", col))
      );
      thead.appendChild(htr);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      items.forEach((c) => {
        const tr = document.createElement("tr");
        tr.appendChild(el("td", "", c.name || ""));
        tr.appendChild(el("td", "", c.version || "—"));
        tr.appendChild(el("td", "", c.license || "—"));
        tr.appendChild(el("td", "muted", c.purl || "—"));
        const stTd = document.createElement("td");
        const rawSt = String(c.match_status || "not_checked");
        const displaySt = humanizeSbomMatchStatus(rawSt, isTech);
        const cls = rawSt.startsWith("CVE-")
          ? "pill-red"
          : rawSt.startsWith("no_known")
            ? "pill-green"
            : "pill-slate";
        stTd.appendChild(el("span", `status-pill ${cls}`, displaySt));
        tr.appendChild(stTd);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      compBox.appendChild(table);
    }

    const sbomSettingsLink = document.getElementById("sbom-goto-settings-link");
    if (sbomSettingsLink) {
      sbomSettingsLink.addEventListener("click", () => switchTab("settings"));
    }

    const runSbomFn = async () => {
      const p = document.getElementById("sbom-path-input").value.trim();
      const st = document.getElementById("sbom-status");
      if (!p) {
        st.textContent = "Please choose an SBOM JSON file.";
        return;
      }
      st.textContent = "Analyzing SBOM inside isolated worker...";
      try {
        const resp = await apiFetch("/api/scan/sbom", {
          method: "POST",
          body: JSON.stringify({ path: p }),
        });
        const data = await resp.json();
        renderSbomInventory(data);
        renderResult(data);
      } catch (err) {
        st.textContent = err.message;
      }
    };
    const pickSbomFn = async (autoRun) => {
      try {
        const chosen = await openNativePicker("file", "sbom");
        if (!chosen) return;
        document.getElementById("sbom-path-input").value = chosen;
        const parts = chosen.split(/[\\/]/);
        document.getElementById("sbom-selected-name").textContent = parts[parts.length - 1] || chosen;
        document.getElementById("sbom-selected-path").textContent = chosen;
        if (autoRun) await runSbomFn();
      } catch (err) {
        document.getElementById("sbom-status").textContent = err.message;
      }
    };
    if (browseSbomBtn) {
      browseSbomBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        pickSbomFn(false);
      });
    }
    if (sbomZone) {
      sbomZone.addEventListener("dblclick", () => pickSbomFn(true));
    }
    const runSbomBtn = document.getElementById("run-sbom-btn");
    if (runSbomBtn) {
      runSbomBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        runSbomFn();
      });
    }
    const runCompBtn = document.getElementById("run-compliance-btn");
    if (runCompBtn) {
      runCompBtn.addEventListener("click", loadCompliance);
    }
    async function exportCompliance(format) {
      const r = await apiFetch(`/api/compliance/dossier?format=${format}`);
      const blob = new Blob([await r.text()], {
        type: format === "json" ? "application/json" : "text/html",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `trustlens-compliance-dossier.${format}`;
      a.click();
      URL.revokeObjectURL(url);
    }
    const expCompHtml = document.getElementById("export-compliance-html-btn");
    if (expCompHtml) {
      expCompHtml.addEventListener("click", () => exportCompliance("html"));
    }
    const expCompJson = document.getElementById("export-compliance-json-btn");
    if (expCompJson) {
      expCompJson.addEventListener("click", () => exportCompliance("json"));
    }
  });
})();
