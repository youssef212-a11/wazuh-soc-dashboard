const $ = s => document.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt = n => Number(n ?? 0).toLocaleString();
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const SEV = [["critical","Critical (15+)"],["high","High (12–14)"],["medium","Medium (7–11)"],["low","Low (0–6)"]];
const SEV_KEYS = ["critical", "high", "medium", "low"];
const sevKey = s => { s = String(s ?? "").toLowerCase(); return SEV_KEYS.includes(s) ? s : "low"; };  // allow-list: never interpolate raw data into CSS
const sevOf = l => l >= 15 ? "critical" : l >= 12 ? "high" : l >= 7 ? "medium" : "low";
const sevCell = l => `<span class="sev"><span class="dot" style="background:var(--sev-${sevOf(l)})"></span>${esc(l)}</span>`;
const state = { range: "24h", agent: "", minLevel: 0, q: "", timer: null, charts: {}, agentStatus: "" };
let agentsCache = [];

async function api(path, params = {}) {
  const u = new URL(path, document.baseURI);  // relative: works at / and under a sub-path like /wazuh/
  Object.entries(params).forEach(([k, v]) => v !== "" && v != null && u.searchParams.set(k, v));
  const r = await fetch(u, { credentials: "same-origin" });
  if (!r.ok) throw new Error(`${path}: ${r.status} ${(await r.text()).slice(0, 300)}`);
  return r.json();
}

// ---------- charts
function baseOpts(horizontal) {
  const grid = css("--grid"), ink2 = css("--ink-2"), axis = css("--axis");
  return {
    responsive: true, maintainAspectRatio: false, animation: false,
    indexAxis: horizontal ? "y" : "x",
    interaction: { mode: horizontal ? "nearest" : "index", intersect: horizontal },
    plugins: { legend: { display: false },
      tooltip: { backgroundColor: css("--surface"), titleColor: css("--ink"), bodyColor: css("--ink"),
        borderColor: css("--border"), borderWidth: 1, padding: 10, boxPadding: 4, usePointStyle: true } },
    scales: {
      x: { grid: { color: horizontal ? grid : "transparent" }, border: { color: axis }, ticks: { color: ink2, maxRotation: 0, autoSkipPadding: 16 } },
      y: { grid: { color: horizontal ? "transparent" : grid }, border: { color: axis }, ticks: { color: ink2, autoSkip: false } },
    },
  };
}
function upsert(id, cfg) {
  if (state.charts[id]) state.charts[id].destroy();
  state.charts[id] = new Chart(document.getElementById(id), cfg);
}
function hbar(id, rows, color, onClick) {
  const opts = baseOpts(true);
  opts.scales.y.ticks.callback = function (v) { const l = this.getLabelForValue(v); return l.length > 22 ? l.slice(0, 21) + "…" : l; };
  if (onClick) opts.onClick = (e, els) => els[0] && onClick(rows[els[0].index].key);
  upsert(id, { type: "bar", options: opts, data: { labels: rows.map(r => r.key),
    datasets: [{ label: "Alerts", data: rows.map(r => r.count), backgroundColor: color,
      borderRadius: 4, borderSkipped: "start", barPercentage: 0.7, categoryPercentage: 0.9 }] } });
}

function renderTimeline(tl) {
  const span = { "1h": 0, "24h": 1, "7d": 2, "30d": 3 }[state.range];
  const lab = tl.map(b => { const d = new Date(b.t);
    return span === 0 || span === 1 ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
      : span === 2 ? d.toLocaleString([], { weekday: "short", hour: "2-digit" }) : d.toLocaleDateString([], { month: "short", day: "numeric" }); });
  const opts = baseOpts(false);
  opts.scales.x.stacked = opts.scales.y.stacked = true;
  opts.scales.y.ticks.autoSkip = true;
  opts.plugins.tooltip.callbacks = { footer: items => "Total: " + fmt(items.reduce((s, i) => s + i.raw, 0)) };
  const surface = css("--surface");
  upsert("c-timeline", { type: "bar", options: opts, data: { labels: lab,
    datasets: [...SEV].reverse().map(([k, name]) => ({ label: name, data: tl.map(b => b[k] || 0),
      backgroundColor: css(`--sev-${k}`), borderColor: surface, borderWidth: { top: 2 }, borderSkipped: "bottom",
      borderRadius: 0, categoryPercentage: 0.9, barPercentage: 0.92 })) } });
}

// ---------- tables
function table(el, head, rows, empty = "No data") {
  el.innerHTML = `<thead><tr>${head.map(h => `<th class="${h[1] || ""}">${h[0]}</th>`).join("")}</tr></thead>
    <tbody>${rows.length ? rows.join("") : `<tr><td colspan="${head.length}" class="muted">${empty}</td></tr>`}</tbody>`;
}
const ago = ts => { if (!ts) return "never"; const s = (Date.now() - new Date(ts)) / 1000;
  return s < 5 ? "just now" : s < 90 ? `${Math.round(s)}s ago` : s < 5400 ? `${Math.round(s / 60)}m ago` : s < 172800 ? `${Math.round(s / 3600)}h ago` : `${Math.round(s / 86400)}d ago`; };
const statusDot = s => ({ active: "var(--good)", disconnected: "var(--sev-critical)", pending: "var(--sev-medium)" }[s] || "var(--axis)");

function renderAgentsTable() {
  const rows = agentsCache.filter(a => !state.agentStatus || a.status === state.agentStatus).map(a => `
    <tr class="click" data-agent="${esc(a.name)}"><td>${esc(a.id)}</td><td><b>${esc(a.name)}</b></td><td>${esc(a.ip)}</td>
    <td><span class="status"><span class="dot" style="background:${statusDot(a.status)}"></span>${esc(a.status)}</span></td>
    <td>${esc(a.os)}</td><td>${esc(a.version)}</td><td>${(a.groups || []).map(g => `<span class="pill">${esc(g)}</span>`).join(" ")}</td>
    <td title="${esc(a.last_keepalive)}">${ago(a.last_keepalive)}</td></tr>`);
  table($("#t-agentlist"), [["ID"], ["Name"], ["IP"], ["Status"], ["OS"], ["Version"], ["Groups"], ["Last keep-alive"]], rows);
  $("#t-agentlist").querySelectorAll("tr[data-agent]").forEach(tr => tr.onclick = () => setAgent(tr.dataset.agent));
}

function renderAlerts(list) {
  const rows = list.map((a, i) => `
    <tr class="click" data-i="${i}"><td style="white-space:nowrap" title="${esc(a.timestamp)}">${esc(new Date(a.timestamp).toLocaleString())}</td>
    <td>${sevCell(a.level)}</td><td>${esc(a.rule_id)}</td><td class="trunc">${esc(a.description)}</td>
    <td>${esc(a.agent)}</td><td>${esc(a.srcip || "")}</td><td>${(a.mitre || []).map(m => `<span class="pill">${esc(m)}</span>`).join(" ")}</td></tr>
    <tr hidden data-log="${i}"><td colspan="7"><pre class="log">${esc(a.full_log || "(no full_log)")}</pre>
    <div class="muted" style="margin-top:6px">groups: ${esc((a.groups || []).join(", "))}${a.srcuser ? " · user: " + esc(a.srcuser) : ""} · agent id: ${esc(a.agent_id)} · doc: ${esc(a.id)}</div></td></tr>`);
  table($("#t-alerts"), [["Time"], ["Level"], ["Rule"], ["Description"], ["Agent"], ["Src IP"], ["MITRE"]], rows, "No alerts match");
  $("#t-alerts").querySelectorAll("tr[data-i]").forEach(tr => tr.onclick = () => {
    const d = $(`#t-alerts tr[data-log="${tr.dataset.i}"]`); d.hidden = !d.hidden; });
}

function renderPosture(items, mode) {
  const order = { high: 0, medium: 1, low: 2, info: 3 };
  const color = { high: "critical", medium: "high", low: "medium", info: "low" };
  items = [...items].sort((a, b) => order[a.level] - order[b.level]);
  $("#posture").hidden = false;
  const issues = items.filter(i => i.level !== "info").length;
  $("#posture-count").textContent = issues ? `${issues} issue${issues > 1 ? "s" : ""}` : "OK";
  if (!items.length) { $("#t-posture").innerHTML = `<tbody><tr><td class="posture-ok">✓ All configuration checks passed</td></tr></tbody>`; return; }
  table($("#t-posture"), [["Severity"], ["Issue"], ["Details"], ["How to fix"]], items.map(i => `<tr>
    <td><span class="sev"><span class="dot" style="background:var(--sev-${color[i.level] || "low"})"></span>${esc(i.level)}</span></td>
    <td><b>${esc(i.title)}</b></td><td>${esc(i.detail)}</td><td>${esc(i.fix)}</td></tr>`));
}

// ---------- load
function setAgent(name) { state.agent = name; $("#agent").value = name; load(); window.scrollTo({ top: 0, behavior: "smooth" }); }

async function loadAlerts() {
  try { renderAlerts(await api("api/alerts", { range: state.range, agent: state.agent, min_level: state.minLevel, q: state.q, size: 100 })); }
  catch (e) { showErr(e); }
}
function showErr(e) { const el = $("#err"); el.style.display = "block"; el.innerHTML = `<b>Error talking to Wazuh:</b> ${esc(e.message)}`; }

async function load() {
  $("#err").style.display = "none";
  const p = { range: state.range, agent: state.agent, min_level: state.minLevel };
  const [ov, ag, vu] = await Promise.allSettled([api("api/overview", p), api("api/agents"), api("api/vulnerabilities", { agent: state.agent })]);
  [ov, ag, vu].filter(r => r.status === "rejected").forEach(r => showErr(r.reason));

  if (ov.status === "fulfilled") {
    const o = ov.value;
    $("#k-total").textContent = fmt(o.total);
    $("#k-total-sub").textContent = `last ${state.range}${state.agent ? " · " + state.agent : ""}`;
    $("#k-crit").textContent = fmt(o.severity.critical);
    $("#k-high").textContent = fmt(o.severity.high);
    $("#k-auth").textContent = fmt(o.auth_failures);
    renderTimeline(o.timeline);
    hbar("c-tactics", o.tactics, css("--series-1"));
    hbar("c-agents", o.top_agents, css("--series-1"), setAgent);
    hbar("c-groups", o.groups, css("--series-1"));
    table($("#t-rules"), [["Rule"], ["Description"], ["Level"], ["Count", "num"]],
      o.top_rules.map(r => `<tr><td>${esc(r.id)}</td><td>${esc(r.description)}</td><td>${sevCell(r.level)}</td><td class="num">${fmt(r.count)}</td></tr>`));
    table($("#t-tech"), [["ID"], ["Technique"], ["Count", "num"]],
      o.techniques.map(t => `<tr><td><a href="https://attack.mitre.org/techniques/${esc(String(t.id).replace(".", "/"))}/" target="_blank" rel="noopener" style="color:var(--series-1)">${esc(t.id)}</a></td><td>${esc(t.key)}</td><td class="num">${fmt(t.count)}</td></tr>`));
    table($("#t-ips"), [["Source IP"], ["Count", "num"]],
      o.src_ips.map(r => `<tr><td>${esc(r.key)}</td><td class="num">${fmt(r.count)}</td></tr>`));
  }
  if (ag.status === "fulfilled") {
    const s = ag.value.summary; agentsCache = ag.value.agents;
    $("#k-agents").textContent = `${fmt(s.active)} / ${fmt(s.total)}`;
    $("#k-agents-sub").textContent = `${fmt(s.disconnected)} disconnected · ${fmt(s.never_connected)} never connected`;
    $("#agents-hint").textContent = `${fmt(s.total)} enrolled · click a row to filter the dashboard by agent`;
    const sel = $("#agent"), cur = state.agent;
    sel.innerHTML = `<option value="">All agents</option>` + agentsCache.filter(a => a.id !== "000")
      .map(a => `<option value="${esc(a.name)}">${esc(a.name)}</option>`).join("");
    sel.value = cur;
    renderAgentsTable();
  }
  if (vu.status === "fulfilled") {
    const v = vu.value;
    $("#k-vuln").textContent = fmt(v.severity.critical);
    $("#k-vuln-sub").textContent = `${fmt(v.severity.high)} high · ${fmt(v.total)} total`;
    $("#vuln-hint").textContent = `${fmt(v.total)} vulnerability findings${state.agent ? " on " + state.agent : ""}`;
    const rows = [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]];
    const opts = baseOpts(true);
    upsert("c-vulns", { type: "bar", options: opts, data: { labels: rows.map(r => r[1]),
      datasets: [{ label: "Findings", data: rows.map(r => v.severity[r[0]]), backgroundColor: rows.map(r => css(`--sev-${r[0]}`)),
        borderRadius: 4, borderSkipped: "start", barPercentage: 0.7 }] } });
    table($("#t-cves"), [["CVE"], ["Severity"], ["Package"], ["CVSS", "num"], ["Agents", "num"]],
      v.top_cves.map(c => `<tr><td><a href="https://nvd.nist.gov/vuln/detail/${esc(c.id)}" target="_blank" rel="noopener" style="color:var(--series-1)">${esc(c.id)}</a></td>
        <td><span class="sev"><span class="dot" style="background:var(--sev-${sevKey(c.severity)})"></span>${esc(c.severity)}</span></td>
        <td>${esc(c.package)}</td><td class="num">${c.score != null ? esc(c.score) : ""}</td><td class="num">${fmt(c.count)}</td></tr>`));
  }
  await loadAlerts();
}

function schedule() { clearInterval(state.timer); const s = +$("#refresh").value; if (s) state.timer = setInterval(load, s * 1000); }

// ---------- wiring
$("#sev-legend").innerHTML = SEV.map(([k, n]) => `<span><span class="dot" style="background:var(--sev-${k})"></span>${n}</span>`).join("");
$("#range").onclick = e => { const b = e.target.closest("button"); if (!b) return;
  $("#range").querySelectorAll("button").forEach(x => x.setAttribute("aria-pressed", x === b)); state.range = b.dataset.v; load(); };
$("#agent").onchange = e => { state.agent = e.target.value; load(); };
$("#minlevel").onchange = e => { state.minLevel = +e.target.value; load(); };
$("#agent-status").onchange = e => { state.agentStatus = e.target.value; renderAgentsTable(); };
$("#refresh").onchange = schedule;
$("#reload").onclick = load;
let qt; $("#q").oninput = e => { clearTimeout(qt); qt = setTimeout(() => { state.q = e.target.value.trim(); loadAlerts(); }, 300); };
$("#theme").onclick = () => { const r = document.documentElement;
  const dark = r.dataset.theme ? r.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  r.dataset.theme = dark ? "light" : "dark"; try { localStorage.setItem("theme", r.dataset.theme); } catch {} load(); };
try { const t = localStorage.getItem("theme"); if (t) document.documentElement.dataset.theme = t; } catch {}

api("api/status").then(s => {
  $("#mode").textContent = s.mode === "live" ? "LIVE" : "DEMO DATA"; $("#mode").classList.toggle("live", s.mode === "live");
  $("#mgr").textContent = `${s.manager.name || ""} · Wazuh ${s.manager.version || ""}`;
  renderPosture(s.posture || [], s.mode);
}).catch(showErr);
load(); schedule();
