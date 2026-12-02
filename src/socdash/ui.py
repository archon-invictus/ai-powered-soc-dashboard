"""The dashboard UI.

One self-contained HTML document with inline CSS and JS. No build step, no CDN, no
framework — it is served by the same stdlib server as the API, so `socdash serve`
is genuinely the only command needed.

It polls `/api/incidents` and `/api/metrics` and re-renders. Triage actions post
back to the API, so the buttons actually work rather than being decorative.
"""

from __future__ import annotations

__all__ = ["INDEX_HTML"]

INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SOC Dashboard</title>
<style>
  :root {
    --bg: #0b0f14; --panel: #121a23; --panel-2: #17212c; --line: #223040;
    --text: #d7e2ee; --muted: #7f93a8; --accent: #4fc3f7;
    --crit: #ff4d6d; --high: #ff8a3d; --med: #ffd166; --low: #6ec1e4; --info: #7f93a8;
    --ok: #4ade80;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font: 14px/1.5 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }
  header {
    display: flex; align-items: center; gap: 14px;
    padding: 16px 24px; border-bottom: 1px solid var(--line); background: var(--panel);
  }
  header h1 { font-size: 16px; margin: 0; letter-spacing: .3px; }
  header .sub { color: var(--muted); font-size: 12px; }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--ok); box-shadow: 0 0 8px var(--ok); }
  .spacer { flex: 1; }
  main { padding: 20px 24px; display: grid; gap: 18px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; }
  .card {
    background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 16px;
  }
  .card .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .8px; }
  .card .value { font-size: 28px; font-weight: 650; margin-top: 6px; font-variant-numeric: tabular-nums; }
  .card .hint { color: var(--muted); font-size: 11px; margin-top: 2px; }
  .cols { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
  @media (max-width: 900px) { .cols { grid-template-columns: 1fr; } }
  h2 { font-size: 12px; text-transform: uppercase; letter-spacing: .9px; color: var(--muted); margin: 0 0 12px; }
  .bar-row { display: grid; grid-template-columns: 84px 1fr 34px; align-items: center; gap: 10px; margin-bottom: 8px; }
  .bar { height: 8px; border-radius: 4px; background: var(--panel-2); overflow: hidden; }
  .bar > i { display: block; height: 100%; border-radius: 4px; }
  table { width: 100%; border-collapse: collapse; }
  th {
    text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: .7px;
    color: var(--muted); padding: 8px 10px; border-bottom: 1px solid var(--line); font-weight: 600;
  }
  td { padding: 10px; border-bottom: 1px solid #1a2531; vertical-align: middle; }
  tr:hover td { background: #141d27; }
  .pill {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 11px; font-weight: 650; letter-spacing: .3px;
  }
  .risk { font-variant-numeric: tabular-nums; font-weight: 700; }
  .tag {
    display: inline-block; font-size: 11px; padding: 1px 7px; border-radius: 4px;
    background: var(--panel-2); color: var(--muted); margin-right: 4px; border: 1px solid var(--line);
  }
  .title-cell { max-width: 380px; }
  .title-cell .factors { color: var(--muted); font-size: 11px; margin-top: 3px; }
  button {
    background: var(--panel-2); color: var(--text); border: 1px solid var(--line);
    border-radius: 6px; padding: 5px 10px; font-size: 12px; cursor: pointer;
  }
  button:hover { border-color: var(--accent); color: var(--accent); }
  button.primary { border-color: #2b6f8a; }
  .empty { color: var(--muted); padding: 24px; text-align: center; }
  footer { color: var(--muted); font-size: 11px; padding: 0 24px 24px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
</style>
</head>
<body>
<header>
  <span class="dot" id="live"></span>
  <h1>SOC Dashboard</h1>
  <span class="sub" id="subtitle">connecting…</span>
  <span class="spacer"></span>
  <button onclick="refresh()">Refresh</button>
</header>

<main>
  <section class="kpis" id="kpis"></section>

  <section class="cols">
    <div class="card">
      <h2>Open incidents by severity</h2>
      <div id="severity"></div>
    </div>
    <div class="card">
      <h2>Top ATT&amp;CK techniques</h2>
      <div id="techniques"></div>
    </div>
  </section>

  <section class="card">
    <h2>Incident queue</h2>
    <table>
      <thead>
        <tr><th>Risk</th><th>Sev</th><th>Incident</th><th>Techniques</th><th>Status</th><th></th></tr>
      </thead>
      <tbody id="incidents"></tbody>
    </table>
    <div class="empty" id="empty" style="display:none">No incidents yet — POST some events to <code>/api/ingest</code>.</div>
  </section>
</main>
<footer>
  Scoring is explainable: every point comes from a named factor shown under each incident.
</footer>

<script>
const SEV_COLOR = {CRITICAL:"var(--crit)", HIGH:"var(--high)", MEDIUM:"var(--med)", LOW:"var(--low)", INFO:"var(--info)"};

function el(tag, attrs, ...kids) {
  const node = document.createElement(tag);
  Object.assign(node, attrs || {});
  for (const kid of kids) node.append(kid);
  return node;
}

function pill(text, color) {
  const span = el("span", {className: "pill", textContent: text});
  span.style.background = color + "22";
  span.style.color = color;
  span.style.border = "1px solid " + color + "55";
  return span;
}

function bar(label, count, total, color) {
  const pct = total ? Math.max(2, Math.round((count / total) * 100)) : 0;
  const fill = el("i");
  fill.style.width = pct + "%";
  fill.style.background = color;
  const track = el("div", {className: "bar"}, fill);
  return el("div", {className: "bar-row"},
    el("span", {textContent: label, style: "color:" + color + ";font-size:12px"}),
    track,
    el("span", {textContent: String(count), style: "text-align:right;font-variant-numeric:tabular-nums"})
  );
}

function kpi(label, value, hint) {
  return el("div", {className: "card"},
    el("div", {className: "label", textContent: label}),
    el("div", {className: "value", textContent: value}),
    el("div", {className: "hint", textContent: hint || ""})
  );
}

async function act(id, status) {
  await fetch(`/api/incidents/${id}/status`, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({status})
  });
  refresh();
}

function renderIncidents(rows) {
  const body = document.getElementById("incidents");
  body.replaceChildren();
  document.getElementById("empty").style.display = rows.length ? "none" : "block";

  for (const inc of rows) {
    const color = SEV_COLOR[inc.severity] || "var(--muted)";
    const techniques = (inc.techniques || []).map(t => {
      const tag = el("span", {className: "tag", textContent: t});
      return tag;
    });
    const titleCell = el("td", {className: "title-cell"},
      el("div", {textContent: inc.title}),
      el("div", {className: "factors", textContent: (inc.factors || []).slice(0, 3).join(" · ")})
    );
    const actions = el("td");
    if (inc.status === "new") {
      actions.append(el("button", {textContent: "Triage", onclick: () => act(inc.id, "triaged")}), document.createTextNode(" "));
    }
    if (inc.status !== "closed") {
      actions.append(el("button", {textContent: "Close", onclick: () => act(inc.id, "closed")}));
    }

    body.append(el("tr", {},
      el("td", {className: "risk", textContent: String(inc.risk), style: "color:" + color}),
      el("td", {}, pill(inc.severity, color)),
      titleCell,
      el("td", {}, ...techniques),
      el("td", {textContent: inc.status}),
      actions
    ));
  }
}

function renderMetrics(m) {
  const kpis = document.getElementById("kpis");
  kpis.replaceChildren(
    kpi("Open incidents", String(m.open_incidents || 0), `${m.incidents || 0} total`),
    kpi("Critical + High", String(m.critical_and_high || 0), "open, needs attention"),
    kpi("Events ingested", String(m.events || 0), "normalised alerts"),
    kpi("MTTR", m.mttr_seconds ? Math.round(m.mttr_seconds / 60) + "m" : "—", "mean time to close"),
  );

  const bySev = m.by_severity || {};
  const total = Object.values(bySev).reduce((a, b) => a + b, 0);
  const sevBox = document.getElementById("severity");
  sevBox.replaceChildren(
    ...["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map(s =>
      bar(s, bySev[s] || 0, total, SEV_COLOR[s])
    )
  );

  const techBox = document.getElementById("techniques");
  const tops = m.top_techniques || [];
  techBox.replaceChildren(
    ...(tops.length
      ? tops.map(t => bar(`${t.id}`, t.count, tops[0].count || 1, "var(--accent)"))
      : [el("div", {className: "empty", textContent: "No techniques mapped yet"})])
  );
}

async function refresh() {
  try {
    const [incRes, metRes] = await Promise.all([
      fetch("/api/incidents?limit=50"),
      fetch("/api/metrics"),
    ]);
    renderIncidents(await incRes.json());
    renderMetrics(await metRes.json());
    document.getElementById("subtitle").textContent =
      "live · updated " + new Date().toLocaleTimeString();
  } catch (err) {
    document.getElementById("subtitle").textContent = "disconnected";
  }
}

refresh();
setInterval(refresh, 5000);
</script>
</body>
</html>
"""
