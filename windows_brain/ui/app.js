(() => {
  const state = {
    mode: "standard", // quick | standard | full
    running: false,
    selectedRunId: null,
    currentReport: null,
    selectedCategory: "ALL",
    surfaceRows: [],
    graphNodes: [],
    graphEdges: [],
    eventSource: null,
    lastSeq: 0,
  };

  const $ = (id) => document.getElementById(id);

  const PRESETS = {
    mega_vulnlab: { url: "http://127.0.0.1:8888", host: "127.0.0.1", domain: "", passive: "lab_passive_output.json", mode: "full", useLab: true, limit: 50 },
    nexuscorp: { url: "http://172.19.0.1:9090", host: "172.19.0.1", domain: "", passive: "nexuscorp_passive_output.json", mode: "full", useLab: false, limit: 30 },
    vampi: { url: "http://172.19.0.1:5000", host: "172.19.0.1", domain: "", passive: "", mode: "standard", useLab: false, limit: 20 },
    dvwa: { url: "http://172.19.0.1:8081", host: "172.19.0.1", domain: "", passive: "", mode: "standard", useLab: false, limit: 20 },
    webgoat: { url: "http://172.19.0.1:8082/WebGoat", host: "172.19.0.1", domain: "", passive: "", mode: "standard", useLab: false, limit: 20 },
    juiceshop: { url: "http://172.19.0.1:3000", host: "172.19.0.1", domain: "", passive: "", mode: "standard", useLab: false, limit: 20 },
    mutillidae: { url: "http://172.19.0.1:8083", host: "172.19.0.1", domain: "", passive: "", mode: "standard", useLab: false, limit: 20 },
    dvga: { url: "http://172.19.0.1:5013", host: "172.19.0.1", domain: "", passive: "", mode: "standard", useLab: false, limit: 20 },
    dvna: { url: "http://172.19.0.1:9095", host: "172.19.0.1", domain: "", passive: "", mode: "standard", useLab: false, limit: 20 },
    httpd_2449: { url: "http://172.19.0.1:8084", host: "172.19.0.1", domain: "", passive: "", mode: "standard", useLab: false, limit: 20 },
    metasploitable2: { url: "http://172.19.0.1:8085", host: "172.19.0.1", domain: "", passive: "", mode: "standard", useLab: false, limit: 20 },
    genetec: { url: "https://www.genetec.com", host: "", domain: "genetec.com", passive: "", mode: "standard", useLab: false, limit: 30, webOnly: true },
    stadler: { url: "https://www.stadlerrail.com/", host: "www.stadlerrail.com", domain: "stadlerrail.com", passive: "", mode: "standard", useLab: false, limit: 50 },
  };

  const STAGE_ORDER = ["triage", "subfinder", "nmap", "whatweb", "httpx", "katana", "dirsearch", "secretfinder", "merge"];
  const STAGE_LABELS = {
    triage: "Passive triage",
    subfinder: "Finding subdomains",
    nmap: "Scanning open ports",
    whatweb: "Detecting tech stack",
    httpx: "Checking live URLs",
    katana: "Crawling endpoints",
    dirsearch: "Finding hidden paths",
    secretfinder: "Scanning JS secrets",
    merge: "Building summary",
  };

  const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

  function extractHost(url) {
    try {
      const u = new URL(url.includes("://") ? url : `http://${url}`);
      return u.hostname || "";
    } catch {
      return "";
    }
  }

  // --- Navigation ---
  function switchView(name) {
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
    if (name === "results") {
      loadRunsList();
      if ($("sub-graph").classList.contains("active")) setTimeout(drawGraph, 40);
    }
    if (name === "labs") loadLabs();
    if (name === "benchmarks") loadBenchmarks();
  }

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.querySelectorAll("[data-goto]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.goto));
  });

  document.querySelectorAll(".sub-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".sub-tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".sub-pane").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $("sub-" + btn.dataset.subtab).classList.add("active");
      if (btn.dataset.subtab === "graph") setTimeout(drawGraph, 40);
    });
  });

  function switchSubTab(name) {
    const b = document.querySelector(`.sub-tab[data-subtab="${name}"]`);
    if (b) b.click();
  }

  // --- Scan Mode & Presets ---
  function setMode(mode) {
    state.mode = mode;
    document.querySelectorAll(".mode-card").forEach((c) => c.classList.toggle("active", c.dataset.mode === mode));
  }

  document.querySelectorAll(".mode-card").forEach((card) => {
    card.addEventListener("click", () => setMode(card.dataset.mode));
  });

  function applyPreset(key) {
    const p = PRESETS[key];
    if (!p) return;
    $("inTarget").value = p.url;
    $("inHost").value = p.host;
    $("inDomain").value = p.domain;
    $("inHttpxLimit").value = String(p.limit || 30);
    $("inUseLabFlag").checked = Boolean(p.useLab);
    $("inWebOnly").checked = Boolean(p.webOnly);
    $("inPreset").value = key;
    if (p.passive && Array.from($("inPassive").options).some((o) => o.value === p.passive)) {
      $("inPassive").value = p.passive;
    }
    setMode(p.mode || "standard");
    document.querySelectorAll(".pill-pick[data-preset]").forEach((el) => {
      el.classList.toggle("active", el.dataset.preset === key);
    });
  }

  document.querySelectorAll(".pill-pick[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => applyPreset(btn.dataset.preset));
  });
  $("inPreset").addEventListener("change", (e) => {
    if (e.target.value) applyPreset(e.target.value);
  });
  $("inTarget").addEventListener("input", (e) => {
    const h = extractHost(e.target.value.trim());
    if (h && !$("inWebOnly").checked) $("inHost").value = h;
    $("inUseLabFlag").checked = false;
    document.querySelectorAll(".pill-pick[data-preset]").forEach((el) => el.classList.remove("active"));
  });

  // --- Running UI & Progress ---
  function setRunningUI(isRunning) {
    state.running = isRunning;
    $("btnLaunch").style.display = isRunning ? "none" : "block";
    $("btnStop").style.display = isRunning ? "block" : "none";
    const pill = $("globalStatus");
    pill.classList.toggle("running", isRunning);
    $("globalStatusText").textContent = isRunning ? "Scanning..." : "Ready";
  }

  function updateProgress(stages, activeStage, done = false, exitCode = null) {
    if (!stages) return;
    $("progressCard").style.display = "block";
    let finishedCount = 0;
    document.querySelectorAll("#miniSteps span").forEach((el) => {
      const k = el.dataset.stage;
      const st = stages[k] || "idle";
      el.className = st === "idle" ? "" : st;
      if (st === "done" || st === "skipped" || st === "failed") finishedCount++;
    });
    const pct = done ? 100 : Math.min(95, Math.round((finishedCount / STAGE_ORDER.length) * 100));
    $("progressFill").style.width = `${pct}%`;
    if (done) {
      $("progressTitle").textContent = exitCode === 0 ? "Scan Complete" : `Scan Finished (code ${exitCode})`;
      $("progressMeta").textContent = "100%";
      $("btnOpenResults").style.display = "inline-block";
    } else {
      $("progressTitle").textContent = STAGE_LABELS[activeStage] ? `${STAGE_LABELS[activeStage]}...` : "Scanning...";
      $("progressMeta").textContent = `${pct}%`;
      $("btnOpenResults").style.display = "none";
    }
  }

  function appendLog(text, level = "info", ts = "") {
    const box = $("consoleBox");
    const div = document.createElement("div");
    div.className = `log-line ${level}`;
    div.innerHTML = `<span class="ts">[${ts || new Date().toTimeString().slice(0, 8)}]</span>${esc(text)}`;
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
    if (text && text.trim() && !text.startsWith("┌") && !text.startsWith("│") && !text.startsWith("└")) {
      $("progressLastLine").textContent = text.trim().slice(0, 80);
    }
  }

  $("btnClearLog").addEventListener("click", () => { $("consoleBox").innerHTML = ""; });

  $("btnOpenResults").addEventListener("click", async () => {
    switchView("results");
    if (state.selectedRunId) await loadRunDetail(state.selectedRunId);
    switchSubTab("findings");
  });

  // --- Launch & Stop ---
  $("btnLaunch").addEventListener("click", async () => {
    const url = $("inTarget").value.trim();
    const useLab = $("inUseLabFlag").checked;
    const webOnly = $("inWebOnly").checked;
    const host = webOnly ? "" : ($("inHost").value.trim() || extractHost(url));

    const payload = {
      lab: useLab,
      domain: $("inDomain").value.trim(),
      host,
      url,
      skip_triage: state.mode !== "full",
      skip_web_recon: state.mode === "quick",
      httpx_limit: parseInt($("inHttpxLimit").value || "30", 10),
      passive: state.mode === "full" ? $("inPassive").value : "none",
    };

    $("consoleBox").innerHTML = "";
    $("progressCard").style.display = "block";
    $("progressFill").style.width = "5%";
    $("progressTitle").textContent = "Starting scan...";
    $("progressMeta").textContent = "0%";
    $("btnOpenResults").style.display = "none";

    try {
      const res = await fetch("/api/runs/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        $("progressTitle").textContent = data.error || "Could not start scan";
        setRunningUI(false);
      } else {
        setRunningUI(true);
      }
    } catch (err) {
      $("progressTitle").textContent = `Error: ${err}`;
      setRunningUI(false);
    }
  });

  $("btnStop").addEventListener("click", async () => {
    await fetch("/api/runs/stop", { method: "POST" });
  });

  // --- SSE ---
  function connectStream() {
    if (state.eventSource) state.eventSource.close();
    const es = new EventSource(`/api/runs/stream?since=${state.lastSeq}`);
    state.eventSource = es;

    es.addEventListener("status", (e) => {
      const d = JSON.parse(e.data);
      setRunningUI(Boolean(d.running));
      if (d.running || (d.stages && Object.values(d.stages).some((v) => v !== "idle"))) {
        updateProgress(d.stages, d.active_stage, !d.running, d.exit_code);
      }
      if (d.run_id) state.selectedRunId = d.run_id;
    });

    es.addEventListener("log", (e) => {
      const d = JSON.parse(e.data);
      if (typeof d.seq === "number" && d.seq > state.lastSeq) state.lastSeq = d.seq;
      appendLog(d.text, d.level || "info", d.ts);
    });

    es.addEventListener("system", (e) => {
      const d = JSON.parse(e.data);
      if (typeof d.seq === "number" && d.seq > state.lastSeq) state.lastSeq = d.seq;
      appendLog(d.text, "system", d.ts);
    });

    es.addEventListener("done", async (e) => {
      const data = JSON.parse(e.data);
      if (typeof data.seq === "number" && data.seq > state.lastSeq) state.lastSeq = data.seq;
      appendLog(data.text, data.exit_code === 0 ? "success" : "error", data.ts);
      setRunningUI(false);
      try {
        const latest = await (await fetch("/api/status")).json();
        updateProgress(latest.stages, "merge", true, data.exit_code);
      } catch {
        updateProgress(Object.fromEntries(STAGE_ORDER.map((k) => [k, "done"])), "merge", true, data.exit_code);
      }
      if (data.run_id) state.selectedRunId = data.run_id;
      await loadRunsList();
    });
  }

  // --- Load Status, Runs, Detail ---
  async function loadStatus() {
    const data = await (await fetch("/api/status")).json();
    const sel = $("inPassive");
    sel.innerHTML = "";
    (data.passive_files || []).forEach((f) => {
      const o = document.createElement("option");
      o.value = f;
      o.textContent = f;
      sel.appendChild(o);
    });
    const model = (data.env?.ollama_model || "qwen2.5").replace("ollama/", "");
    $("envHint").textContent = `Local AI (${model}) · Kali MCP connected`;
    setRunningUI(Boolean(data.running));
  }

  async function loadRunsList() {
    const data = await (await fetch("/api/runs")).json();
    const runs = data.runs || [];
    const sel = $("runSelect");
    sel.innerHTML = "";
    if (!runs.length) {
      sel.innerHTML = `<option value="">No scans yet</option>`;
      return;
    }
    runs.forEach((r) => {
      const o = document.createElement("option");
      o.value = r.run_id;
      o.textContent = `${r.target_url || r.run_id} (${r.timestamp})`;
      sel.appendChild(o);
    });
    const chosen = runs.some((r) => r.run_id === state.selectedRunId) ? state.selectedRunId : runs[0].run_id;
    sel.value = chosen;
    await loadRunDetail(chosen);
  }

  $("runSelect").addEventListener("change", (e) => { if (e.target.value) loadRunDetail(e.target.value); });
  $("btnRefreshRuns").addEventListener("click", loadRunsList);

  async function loadRunDetail(runId) {
    state.selectedRunId = runId;
    const res = await fetch(`/api/runs/${encodeURIComponent(runId)}`);
    if (!res.ok) return;
    const report = await res.json();
    state.currentReport = report;
    renderReport(report);
  }

  function renderReport(report) {
    const c = report.counts || {};
    const wat = report.attack_surface?.web_attack_targets || {};
    const graph = report.graph_seed || { nodes: [], edges: [] };

    $("resultsSubtitle").textContent = `${report.scope?.active_url || report.scope?.active_host || "Local"} · ${report.run_id}`;
    $("statServices").textContent = c.services ?? 0;
    $("statUrls").textContent = c.crawled_urls ?? 0;
    $("statPaths").textContent = c.hidden_interesting_paths ?? 0;
    $("statSecrets").textContent = (c.js_secrets ?? 0) + (c.exposed_secrets ?? 0);

    // Flatten findings
    const rows = [];
    const catCounts = { ALL: 0 };
    Object.entries(wat).forEach(([cat, val]) => {
      const items = Array.isArray(val) ? val : (val && Array.isArray(val.candidates) ? val.candidates : []);
      if (!items.length) return;
      catCounts[cat] = items.length;
      catCounts.ALL += items.length;
      items.forEach((it) => {
        if (typeof it === "string") {
          rows.push({ cat, target: it, details: "" });
        } else if (it && typeof it === "object") {
          const target = it.url || it.path || it.endpoint || it.action || it.value || JSON.stringify(it).slice(0, 80);
          const parts = [];
          if (it.method) parts.push(it.method);
          if (it.status || it.status_code) parts.push(`HTTP ${it.status || it.status_code}`);
          if (it.type) parts.push(it.type);
          if (Array.isArray(it.params) && it.params.length) parts.push(it.params.join(", "));
          rows.push({ cat, target: String(target), details: parts.join(" · ") });
        }
      });
    });
    state.surfaceRows = rows;
    state.selectedCategory = "ALL";
    renderCatPills(catCounts);
    renderSurfaceTable();
    renderAISummary(report.llm_decisions || {});
    state.graphNodes = graph.nodes || [];
    state.graphEdges = graph.edges || [];
    if ($("sub-graph").classList.contains("active")) drawGraph();
    $("rawJsonPre").textContent = JSON.stringify(report, null, 2);
  }

  function renderCatPills(catCounts) {
    const wrap = $("catPills");
    wrap.innerHTML = "";
    Object.entries(catCounts).forEach(([cat, cnt]) => {
      const p = document.createElement("button");
      p.type = "button";
      p.className = "cat-pill" + (cat === state.selectedCategory ? " active" : "");
      p.textContent = `${cat === "ALL" ? "All" : cat} (${cnt})`;
      p.addEventListener("click", () => {
        state.selectedCategory = cat;
        document.querySelectorAll(".cat-pill").forEach((x) => x.classList.remove("active"));
        p.classList.add("active");
        renderSurfaceTable();
      });
      wrap.appendChild(p);
    });
  }

  function renderSurfaceTable() {
    const q = ($("surfaceSearch").value || "").toLowerCase().trim();
    const list = state.surfaceRows.filter((r) => {
      if (state.selectedCategory !== "ALL" && r.cat !== state.selectedCategory) return false;
      if (q && !`${r.cat} ${r.target} ${r.details}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const tbody = $("surfaceTableBody");
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="3" class="empty">No matching findings.</td></tr>`;
      return;
    }
    tbody.innerHTML = list.slice(0, 200).map((r) => `
      <tr>
        <td><span class="badge red">${esc(r.cat)}</span></td>
        <td class="mono">${esc(r.target)}</td>
        <td class="mono-muted">${esc(r.details)}</td>
      </tr>
    `).join("");
  }

  $("surfaceSearch").addEventListener("input", renderSurfaceTable);

  const AI_TITLES = {
    post_recon: "Overall Recommendation",
    post_triage: "Passive Triage Notes",
    post_nmap: "Port Risk Ranking",
    post_httpx: "Target Selection",
    post_katana: "Endpoint Vectors",
    post_dirsearch: "Hidden Paths",
    post_secretfinder: "Secret Exposure",
  };

  function renderAISummary(decs) {
    const box = $("decisionsList");
    const entries = Object.entries(decs).filter(([, v]) => v && !v.skipped);
    if (!entries.length) {
      box.innerHTML = `<div class="empty">No AI summary recorded for this scan.</div>`;
      return;
    }
    entries.sort(([a], [b]) => (a === "post_recon" ? -1 : b === "post_recon" ? 1 : 0));
    box.innerHTML = entries.map(([k, v]) => {
      let body = "";
      if (v.error || v.parse_error) {
        body = `<p>${esc(v.error || "Could not parse AI response.")}</p>`;
      } else if (k === "post_recon") {
        body = `<p><strong>Top target:</strong> <span class="mono">${esc(v.attack_path || "-")}</span></p><p style="margin-top:6px;">${esc(v.rationale || "")}</p>`;
      } else if (k === "post_nmap" && Array.isArray(v.ranking)) {
        body = `<ul>${v.ranking.slice(0, 5).map((r) => `<li><strong>Port ${esc(r.port)}</strong> (${esc(r.risk || "")}): ${esc(r.why || "")}</li>`).join("")}</ul>`;
      } else if (k === "post_dirsearch" && Array.isArray(v.critical_paths)) {
        body = `<ul>${v.critical_paths.slice(0, 5).map((p) => `<li><span class="mono">${esc(p.path)}</span> — ${esc(p.risk || "")}</li>`).join("")}</ul>`;
      } else {
        body = `<p>${esc(v.summary || v.priority_rationale || v.reasoning || v.immediate_focus || v.auth_impact || JSON.stringify(v).slice(0, 220))}</p>`;
      }
      return `
        <div class="ai-card ${k === "post_recon" ? "wide" : ""}">
          <div class="ai-card-head">
            <strong>${esc(AI_TITLES[k] || k)}</strong>
            <span class="badge ${v.error ? "warn" : "ok"}">${v.error ? "ERROR" : "OK"}</span>
          </div>
          ${body}
        </div>
      `;
    }).join("");
  }

  // --- Labs View ---
  async function loadLabs() {
    const data = await (await fetch("/api/labs")).json();
    const labs = data.labs || [];
    $("labsGrid").innerHTML = labs.map((lab) => `
      <div class="lab-card ${lab.running ? "up" : ""}">
        <div class="lab-top">
          <div class="lab-name">${esc(lab.name)}</div>
          <span class="badge ${lab.running ? "ok" : lab.installed ? "" : "warn"}">${lab.running ? "Running" : lab.installed ? "Ready" : "Missing"}</span>
        </div>
        <div class="lab-stack">${esc(lab.stack)}</div>
        <div class="lab-desc">${esc(lab.notes)}</div>
        <div class="lab-btns">
          ${lab.installed ? (
            lab.running
              ? `<button class="btn-subtle" data-stop="${esc(lab.id)}">Stop</button>`
              : `<button class="btn-subtle" data-start="${esc(lab.id)}">Start Lab</button>`
          ) : ""}
          <button class="btn-accent" data-use="${esc(lab.id)}">Scan This Lab</button>
        </div>
      </div>
    `).join("");

    document.querySelectorAll("[data-start]").forEach((b) => {
      b.addEventListener("click", async () => {
        b.disabled = true; b.textContent = "Starting...";
        await fetch(`/api/labs/${encodeURIComponent(b.dataset.start)}/start`, { method: "POST" });
        setTimeout(loadLabs, 1400);
      });
    });
    document.querySelectorAll("[data-stop]").forEach((b) => {
      b.addEventListener("click", async () => {
        b.disabled = true; b.textContent = "Stopping...";
        await fetch(`/api/labs/${encodeURIComponent(b.dataset.stop)}/stop`, { method: "POST" });
        setTimeout(loadLabs, 900);
      });
    });
    document.querySelectorAll("[data-use]").forEach((b) => {
      b.addEventListener("click", () => {
        applyPreset(b.dataset.use);
        switchView("scan");
      });
    });
  }

  $("btnRefreshLabs").addEventListener("click", loadLabs);

  // --- Benchmarks (Paper Table) ---
  async function loadBenchmarks() {
    const data = await (await fetch("/api/benchmarks")).json();
    const rows = data.benchmarks || [];
    const okTools = rows.reduce((a, r) => a + Object.values(r.artifact_status || {}).filter((v) => v === "success").length, 0);
    const allTools = rows.reduce((a, r) => a + Object.values(r.artifact_status || {}).filter((v) => v && v !== "skipped").length, 0);
    const totalSec = rows.reduce((a, r) => a + (r.timing_and_tokens?.wall_clock_seconds || 0), 0);
    const totalTok = rows.reduce((a, r) => a + (r.timing_and_tokens?.decision_token_usage?.total_tokens || 0), 0);

    $("bCount").textContent = rows.length;
    $("bTools").textContent = `${okTools}/${allTools}`;
    $("bTime").textContent = `${(totalSec / 60).toFixed(1)}m`;
    $("bTokens").textContent = totalTok.toLocaleString();

    const tbody = $("benchTableBody");
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty">No benchmarks found.</td></tr>`;
      return;
    }
    tbody.innerHTML = rows.map((r) => {
      const art = r.artifact_status || {};
      const tOk = Object.values(art).filter((v) => v === "success").length;
      const tAll = Object.values(art).filter((v) => v && v !== "skipped").length;
      const orig = r.url_origin_audit || {};
      const pct = orig.total_crawled ? Math.round((100 * (orig.same_origin_count || 0)) / orig.total_crawled) : 0;
      const c = r.counts || {};
      const sf = r.secretfinder_audit || {};
      const g = r.graph_seed_counts || {};
      const notes = [];
      if (r.pre_scan_challenges?.solved_count === 0) notes.push(`<span class="badge ok">0/${r.pre_scan_challenges.total} pre</span>`);
      if (String(r.container_post_state || "").includes("oom=true")) notes.push(`<span class="badge red">OOM</span>`);
      if (Object.keys(r.external_origin_classifier_fps || {}).length) notes.push(`<span class="badge warn">Ext FP</span>`);
      if ((r.dirsearch_waf_403_filtered || 0) > 0) notes.push(`<span class="badge ok">WAF-${r.dirsearch_waf_403_filtered}</span>`);
      if (!notes.length) notes.push(`<span class="badge">Clean</span>`);
      return `
        <tr style="cursor:pointer;" data-rid="${esc(r.run_id || "")}">
          <td><strong>${esc(r.key)}</strong></td>
          <td class="nowrap"><span class="badge ok">${tOk}/${tAll}</span></td>
          <td class="mono nowrap">${Math.round(r.timing_and_tokens?.wall_clock_seconds || 0)}s</td>
          <td class="mono nowrap">${c.crawled_urls ?? 0} (${pct}%)</td>
          <td class="mono nowrap">${c.forms ?? 0}</td>
          <td class="mono nowrap">${c.hidden_interesting_paths ?? 0}</td>
          <td class="mono nowrap">${sf.retained_count ?? 0}/${sf.filtered_noise_count ?? 0}</td>
          <td class="mono nowrap">${g.nodes ?? 0}/${g.edges ?? 0}</td>
          <td>${notes.join(" ")}</td>
        </tr>
      `;
    }).join("");

    tbody.querySelectorAll("tr[data-rid]").forEach((tr) => {
      tr.addEventListener("click", async () => {
        if (!tr.dataset.rid) return;
        state.selectedRunId = tr.dataset.rid;
        switchView("results");
        switchSubTab("findings");
      });
    });
  }

  $("btnRefreshBench").addEventListener("click", loadBenchmarks);

  // --- Attack Map (Clean Red-Team Graph) ---
  const COLORS = {
    Host: "#ff2a4d", Service: "#f59e0b", WebApp: "#fb7185", LiveURL: "#f43f5e",
    Technology: "#94a3b8", Endpoint: "#22c55e", Parameter: "#fda4af",
    HiddenPath: "#f97316", Secret: "#ff1744", DefenseFlaw: "#eab308",
  };
  let nodesPos = [], edgesAct = [];

  function drawGraph() {
    const canvas = $("graphCanvas");
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const W = Math.max(rect.width, 500), H = 420;
    canvas.width = W * dpr; canvas.height = H * dpr;
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);

    const raw = state.graphNodes.slice(0, 140);
    if (!raw.length) {
      ctx.fillStyle = "#6b7280"; ctx.font = "13px Inter, sans-serif";
      ctx.fillText("No graph data for this scan.", 24, 40);
      return;
    }
    const groups = {};
    raw.forEach((n, i) => {
      const l = n.label || "Node";
      if (!groups[l]) groups[l] = [];
      groups[l].push({ id: n.id || String(i), label: l, name: n.props?.url || n.props?.path || n.props?.address || n.props?.name || n.id });
    });
    const cx = W / 2, cy = H / 2, maxR = Math.min(cx - 44, cy - 28);
    const gNames = Object.keys(groups);
    nodesPos = [];
    const map = {};
    gNames.forEach((g, gi) => {
      const arr = groups[g];
      const rad = (gi === 0 && arr.length === 1) ? 0 : maxR * (0.24 + (0.76 * gi) / Math.max(gNames.length - 1, 1));
      arr.forEach((nd, i) => {
        const ang = (2 * Math.PI * i) / arr.length + gi * 0.45;
        const p = { ...nd, x: cx + rad * Math.cos(ang), y: cy + rad * Math.sin(ang), color: COLORS[g] || "#9ca3af", r: g === "Host" ? 8 : 5 };
        nodesPos.push(p); map[nd.id] = p;
      });
    });
    edgesAct = [];
    ctx.strokeStyle = "rgba(255, 42, 77, 0.22)";
    ctx.lineWidth = 0.9;
    state.graphEdges.forEach((e) => {
      const a = map[e.src || e.source], b = map[e.dst || e.target];
      if (a && b) {
        edgesAct.push({ a, b });
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      }
    });
    nodesPos.forEach((n) => {
      ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = n.color; ctx.fill();
    });
    $("graphLegend").innerHTML = gNames.map((g) => `<span class="leg-item"><span class="leg-dot" style="background:${COLORS[g] || "#9ca3af"};"></span>${esc(g)} (${groups[g].length})</span>`).join("");
  }

  $("graphCanvas").addEventListener("mousemove", (e) => {
    const r = $("graphCanvas").getBoundingClientRect();
    const mx = e.clientX - r.left, my = e.clientY - r.top;
    const hit = nodesPos.find((n) => Math.hypot(n.x - mx, n.y - my) <= n.r + 6);
    const tip = $("graphTooltip");
    if (hit) {
      tip.style.display = "block";
      tip.style.left = `${Math.min(mx + 12, r.width - 260)}px`;
      tip.style.top = `${Math.max(my - 38, 8)}px`;
      tip.innerHTML = `<strong style="color:${hit.color};">${esc(hit.label)}</strong><br/>${esc(hit.name)}`;
    } else tip.style.display = "none";
  });

  $("graphCanvas").addEventListener("mouseleave", () => { $("graphTooltip").style.display = "none"; });
  $("btnDownloadJson").addEventListener("click", () => {
    if (!state.currentReport) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(state.currentReport, null, 2)], { type: "application/json" }));
    a.download = `${state.selectedRunId || "recon"}.json`;
    a.click();
  });

  (async function init() {
    await loadStatus();
    await loadRunsList();
    connectStream();
  })();
})();
