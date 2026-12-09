/// A self-contained HTML dashboard: scores, debt, hotspots and a filterable findings table.

let HEAD = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sift report</title>
<style>
  :root {
    --bg: #f7f7f5; --panel: #ffffff; --ink: #1d1d1b; --muted: #6b6b66; --line: #e4e3df;
    --a: #1f8a4c; --b: #5a9e3a; --c: #c49a14; --d: #d9672b; --f: #c8372d;
    --critical: #b3261e; --high: #d9534f; --medium: #c98a10; --low: #2f7fb5; --info: #8a8a85;
    --chip: #efeeea;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #161615; --panel: #1f1f1e; --ink: #ecebe7; --muted: #9b9a94; --line: #33322f;
      --chip: #2a2a28; --critical: #ff6b61; --high: #f28b82; --medium: #f2c14e; --low: #74b4e6; --info: #8f8e88;
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: var(--bg); color: var(--ink); }
  html, body { max-width: 100vw; overflow-x: hidden; }
  main { width: 100%; max-width: 1180px; margin: 0 auto; padding: 32px 24px 64px; }
  @media (max-width: 600px) { main { padding: 20px 12px 48px; } header { gap: 14px; } .grade { width: 56px; height: 56px; font-size: 30px; } }
  header > div { min-width: 0; overflow-wrap: anywhere; }
  header { display: flex; align-items: center; gap: 24px; margin-bottom: 28px; }
  h1 { font-size: 22px; margin: 0; letter-spacing: -0.01em; }
  h2 { font-size: 15px; margin: 0 0 12px; }
  .sub { color: var(--muted); }
  .grade { width: 76px; height: 76px; border-radius: 18px; display: grid; place-items: center;
           font-size: 40px; font-weight: 700; color: #fff; flex: none; }
  .g-A { background: var(--a); } .g-B { background: var(--b); } .g-C { background: var(--c); }
  .g-D { background: var(--d); } .g-F, .g-E { background: var(--f); }
  .t-A { color: var(--a); } .t-B { color: var(--b); } .t-C { color: var(--c); }
  .t-D { color: var(--d); } .t-F, .t-E { color: var(--f); }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 12px; }
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 16px; }
  .card .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
  .card .big { font-size: 28px; font-weight: 650; margin-top: 2px; display: flex; align-items: baseline; gap: 8px; }
  .card .big small { font-size: 13px; color: var(--muted); font-weight: 400; }
  .meter { height: 6px; background: var(--chip); border-radius: 3px; margin-top: 10px; overflow: hidden; }
  .meter > div { height: 100%; border-radius: 3px; }
  .row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 28px; }
  @media (max-width: 800px) { .row { grid-template-columns: 1fr; } }
  .sevs { display: flex; gap: 6px; flex-wrap: wrap; }
  .sev { display: inline-flex; align-items: center; gap: 6px; padding: 2px 10px 2px 8px; border-radius: 999px;
         background: var(--chip); font-size: 12px; white-space: nowrap; }
  .dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
  .s-critical { background: var(--critical); } .s-high { background: var(--high); } .s-medium { background: var(--medium); }
  .s-low { background: var(--low); } .s-info { background: var(--info); }
  .hot { list-style: none; margin: 0; padding: 0; }
  .hot li { display: flex; justify-content: space-between; gap: 12px; padding: 5px 0; border-bottom: 1px solid var(--line); }
  .hot li:last-child { border: 0; }
  .hot code { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
  .filters { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }
  .filters button { border: 1px solid var(--line); background: var(--panel); color: var(--ink); border-radius: 999px;
                    padding: 4px 12px; cursor: pointer; font: inherit; font-size: 13px; }
  .filters button.on { background: var(--ink); color: var(--panel); border-color: var(--ink); }
  .filters input, .filters select { border: 1px solid var(--line); background: var(--panel); color: var(--ink);
                    border-radius: 8px; padding: 5px 10px; font: inherit; font-size: 13px; }
  .filters input { flex: 1; min-width: 180px; }
  table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: 12px; overflow: hidden; }
  th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { font-size: 12px; color: var(--muted); font-weight: 600; background: var(--chip); cursor: pointer; user-select: none; }
  tr:last-child td { border-bottom: 0; }
  td.loc { overflow-wrap: anywhere; }
  /* The findings table fits the page: fixed columns, long text wraps inside them. */
  table.findings { table-layout: fixed; }
  table.findings td { overflow-wrap: anywhere; }
  table.findings col.c-sev { width: 104px; } table.findings col.c-category { width: 96px; }
  table.findings col.c-file { width: 22%; } table.findings col.c-blame { width: 190px; }
  table.findings col.c-effort_minutes { width: 56px; }
  @media (max-width: 1000px) { table.findings col.c-sev { width: 92px; } table.findings col.c-category { width: 76px; }
    table.findings col.c-blame { width: 140px; } table.findings td, table.findings th { padding: 8px 8px; } }
  /* Phones: each finding is a card. */
  @media (max-width: 720px) {
    table.findings, table.findings tbody, table.findings tr, table.findings td { display: block; width: auto; }
    table.findings thead, table.findings colgroup { display: none; }
    table.findings tr { border-bottom: 1px solid var(--line); padding: 8px 0; }
    table.findings td { border: 0; padding: 2px 12px; }
    table.findings td.k-effort_minutes::before { content: "Fix: "; color: var(--muted); }
    table.findings td:first-child, table.findings td.k-category { display: inline-block; padding-right: 0; color: var(--muted); }
    table.mini th:last-child { width: 18%; }
  }
  table.mini { table-layout: fixed; }
  table.mini th:first-child { width: 40%; }
  @media (max-width: 720px) { table.mini th:first-child { width: 46%; } table.mini th, table.mini td { padding: 6px 6px; } }
  header a { color: inherit; text-decoration-color: var(--line); text-underline-offset: 3px; }
  .snip { color: var(--muted); margin-top: 4px; white-space: pre-wrap; word-break: break-all; }
  .rule { color: var(--muted); font-size: 12px; }
  .row { grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)) !important; }
  .people li { flex-direction: column; align-items: stretch; gap: 4px; }
  .people .who { display: flex; justify-content: space-between; gap: 12px; align-items: baseline; }
  .sevbar { display: flex; height: 5px; border-radius: 3px; overflow: hidden; background: var(--chip); }
  .linkish { background: none; border: 0; padding: 0; font: inherit; color: var(--ink); cursor: pointer;
             text-decoration: underline; text-decoration-color: var(--line); text-underline-offset: 3px; }
  .linkish:hover { text-decoration-color: var(--ink); }
  td.change { font-size: 12.5px; overflow: hidden; }
  .hash { background: var(--chip); border: 0; border-radius: 4px; padding: 1px 6px; color: var(--ink); cursor: pointer; }
  .hash:hover { background: var(--line); }
  .ext { color: var(--muted); text-decoration: none; }
  .summary { color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .uncommitted { color: var(--medium); font-size: 12px; }
  .active { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin: -4px 0 12px; }
  .active:empty { display: none; }
  .scope { background: var(--chip); border-radius: 10px; padding: 10px 14px; margin: 14px 0 0; }
  .trendcard { margin-top: 16px; }
  .trendcard .who { display: flex; justify-content: space-between; align-items: baseline; }
  .scope + h2, .trendcard + h2 { margin-top: 22px; }
  .trendwrap { position: relative; }
  svg.trend { width: 100%; height: auto; display: block; overflow: visible; }
  svg.trend .grid { stroke: var(--line); stroke-width: 1; }
  svg.trend .axis { fill: var(--muted); font-size: 11px; }
  svg.trend .line { fill: none; stroke: var(--ink); stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }
  svg.trend .dot { fill: var(--ink); stroke: var(--panel); stroke-width: 2; }
  svg.trend .endlabel { fill: var(--ink); font-size: 12px; font-weight: 600; }
  svg.trend .cross { stroke: var(--muted); stroke-width: 1; stroke-dasharray: 3 3; }
  .tip { position: absolute; pointer-events: none; background: var(--panel); border: 1px solid var(--line);
         border-radius: 8px; padding: 8px 10px; font-size: 12.5px; box-shadow: 0 4px 14px rgba(0,0,0,.12); min-width: 180px; }
  table.mini { margin-top: 4px; }
  table.mini td, table.mini th { padding: 6px 8px; }
  .chip { border: 1px solid var(--ink); background: var(--ink); color: var(--panel); border-radius: 999px;
          padding: 3px 12px; font: inherit; font-size: 13px; cursor: pointer; }
  .empty { padding: 32px; text-align: center; color: var(--muted); }
  footer { margin-top: 24px; color: var(--muted); font-size: 12px; }
</style>
</head>
<body>
<main id="app"></main>
<script>
const DATA = """

let TAIL = r"""
;
const S = DATA.summary, F = DATA.findings;
const SEVS = ["critical", "high", "medium", "low", "info"];
const el = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v; else if (k === "style") e.style.cssText = v; else e.setAttribute(k, v);
  }
  for (const k of kids) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
};
const dur = m => { const d = Math.floor(m / 480), h = Math.floor((m % 480) / 60), mm = m % 60;
  return d ? `${d}d ${h}h` : h ? `${h}h ${mm}m` : `${mm}m`; };
const gcol = g => `var(--${({A:"a",B:"b",C:"c",D:"d"})[g] || "f"})`;
const app = document.getElementById("app");
document.title = `Sift · ${S.root}`;

const langs = Object.entries(S.languages).map(([k, v]) => `${k} ${v}`).join(" · ");
// When the scan ran, and the commit it describes (linked when the repository is known).
function scanLine() {
  const sc = S.scan || {};
  const parts = [];
  if (sc.time) parts.push(`Scanned ${new Date(sc.time).toLocaleString()} (${sc.time.slice(0, 16).replace("T", " ")} UTC)`);
  const kids = parts.length ? [parts.join("")] : [];
  if (sc.commit) {
    const label = (sc.branch ? `${sc.branch} @ ` : "") + sc.short_commit;
    const url = DATA.repo_url ? `${DATA.repo_url}/commit/${sc.commit}` : "";
    if (kids.length) kids.push(" · ");
    kids.push(url ? el("a", { href: url, class: "mono", title: sc.commit }, label) : el("span", { class: "mono", title: sc.commit }, label));
    if (sc.dirty) kids.push(el("span", { title: "Tracked files had changes that weren't committed, so the scan doesn't match this commit exactly." }, " + uncommitted changes"));
  }
  return el("div", { class: "sub" }, ...kids);
}
app.append(el("header", {},
  el("div", { class: `grade g-${S.grade}` }, S.grade),
  el("div", {},
    el("h1", {}, `${S.root}: code health ${S.overall}/100`),
    el("div", { class: "sub", title: S.path }, `${S.root} · ${S.files} files · ${S.loc.toLocaleString()} lines of code · ${S.functions} functions · ${langs}`),
    scanLine())));

const cards = el("div", { class: "cards" });
for (const c of S.cats) {
  cards.append(el("div", { class: "card" },
    el("div", { class: "label" }, c.name),
    el("div", { class: "big" }, el("span", { class: `t-${c.grade}` }, c.grade), String(c.score), el("small", {}, `${c.count} finding${c.count === 1 ? "" : "s"}`)),
    el("div", { class: "meter" }, el("div", { style: `width:${c.score}%;background:${gcol(c.grade)}` }))));
}
app.append(cards);

const sevChips = el("div", { class: "sevs" }, ...SEVS.map(s =>
  el("span", { class: "sev" }, el("span", { class: `dot s-${s}` }), `${S.by_sev[s] || 0} ${s}`)));
const debt = el("div", { class: "card" },
  el("div", { class: "label" }, "Remediation effort"),
  el("div", { class: "big" }, dur(S.debt_minutes), el("small", {}, "estimated time to fix everything")),
  el("div", { class: "sub", style: "margin:6px 0 12px" },
    `Debt ratio ${(S.debt_ratio * 100).toFixed(1)}% of the time it took to write the code · rating `,
    el("b", { class: `t-${S.debt_rating}` }, S.debt_rating)),
  sevChips);
const hot = el("ul", { class: "hot" });
for (const h of S.hotspots) {
  hot.append(el("li", {}, el("code", { title: h.file }, h.file), el("span", { class: "sub mono" }, `${h.penalty} pts · ${h.count}`)));
}
if (!S.hotspots.length) hot.append(el("li", { class: "sub" }, "No hotspots."));

// ---- Contributors, from git blame ----
const W = { critical: 25, high: 10, medium: 4, low: 1, info: 0 };
const UNCOMMITTED = "__uncommitted", NOBLAME = "__none";
const who = f => !f.blame ? NOBLAME : f.blame.commit ? (f.blame.email || f.blame.author) : UNCOMMITTED;
const people = new Map();
for (const f of F) {
  const k = who(f);
  if (k === NOBLAME) continue;
  const p = people.get(k) || { key: k, name: k === UNCOMMITTED ? "Not committed yet" : f.blame.author,
    email: k === UNCOMMITTED ? "" : f.blame.email, n: 0, pts: 0, sev: {}, commits: new Set(), last: "" };
  p.n++; p.pts += W[f.severity]; p.sev[f.severity] = (p.sev[f.severity] || 0) + 1;
  if (f.blame.commit) { p.commits.add(f.blame.commit); if (f.blame.date > p.last) p.last = f.blame.date; }
  people.set(k, p);
}
const ranked = [...people.values()].sort((a, b) => b.pts - a.pts || b.n - a.n || a.name.localeCompare(b.name));
const unblamed = F.filter(f => who(f) === NOBLAME).length;
const commitUrl = sha => DATA.repo_url && sha ? `${DATA.repo_url}/commit/${sha}` : "";

const panels = [debt, el("div", { class: "card" }, el("h2", {}, "Hotspots"), hot)];
if (ranked.length) {
  const list = el("ul", { class: "hot people" });
  for (const p of ranked.slice(0, 12)) {
    const bar = el("div", { class: "sevbar", title: SEVS.filter(s => p.sev[s]).map(s => `${p.sev[s]} ${s}`).join(", ") },
      ...SEVS.filter(s => p.sev[s]).map(s => el("span", { class: `s-${s}`, style: `flex:${p.sev[s]}` })));
    const name = el("button", { class: "linkish", title: p.email ? `${p.email} · filter to their findings` : "filter" }, p.name);
    name.onclick = () => { setFilter({ person: p.key, commit: "" }); document.getElementById("findings").scrollIntoView({ behavior: "smooth" }); };
    const meta = p.key === UNCOMMITTED ? `${p.n} findings` :
      `${p.n} finding${p.n === 1 ? "" : "s"} · ${p.commits.size} commit${p.commits.size === 1 ? "" : "s"} · last ${p.last}`;
    list.append(el("li", {}, el("div", { class: "who" }, name, el("span", { class: "sub" }, meta)), bar));
  }
  if (ranked.length > 12) list.append(el("li", { class: "sub" }, `${ranked.length - 12} more in the contributor filter below`));
  panels.push(el("div", { class: "card" }, el("h2", {}, "Contributors"),
    el("div", { class: "sub", style: "margin:-6px 0 8px" }, "Who last changed each flagged line (git blame). Click a name to filter."), list));
}
app.append(el("div", { class: "row" }, ...panels));

// ---- Trend: recorded overall scores (.sift/history.jsonl) ----
const H = DATA.history || [];
if (H.length >= 2) {
  const W0 = 1080, H0 = 220, L = 34, R = 44, T = 12, B = 26;
  const NS = "http://www.w3.org/2000/svg";
  const sv = (tag, attrs = {}, text) => {
    const e = document.createElementNS ? document.createElementNS(NS, tag) : document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    if (text !== undefined) e.append(document.createTextNode(text));
    return e;
  };
  const xs = i => L + (W0 - L - R) * (H.length === 1 ? 0 : i / (H.length - 1));
  const ys = v => T + (H0 - T - B) * (1 - v / 100);
  const svg = sv("svg", { viewBox: `0 0 ${W0} ${H0}`, class: "trend", role: "img",
    "aria-label": `Overall score over ${H.length} runs, from ${H[0].overall} to ${H[H.length - 1].overall}` });
  for (const g of [0, 50, 100]) {
    svg.append(sv("line", { x1: L, x2: W0 - R, y1: ys(g), y2: ys(g), class: "grid" }));
    svg.append(sv("text", { x: L - 6, y: ys(g) + 4, class: "axis", "text-anchor": "end" }, String(g)));
  }
  const ticks = H.length <= 6 ? H.map((_, i) => i) : [0, Math.floor((H.length - 1) / 2), H.length - 1];
  for (const i of ticks) svg.append(sv("text", { x: xs(i), y: H0 - 6, class: "axis", "text-anchor": i === 0 ? "start" : i === H.length - 1 ? "end" : "middle" }, H[i].date));
  svg.append(sv("polyline", { points: H.map((e, i) => `${xs(i)},${ys(e.overall)}`).join(" "), class: "line" }));
  const last = H[H.length - 1];
  svg.append(sv("circle", { cx: xs(H.length - 1), cy: ys(last.overall), r: 4, class: "dot" }));
  svg.append(sv("text", { x: xs(H.length - 1) + 8, y: ys(last.overall) + 4, class: "endlabel" }, `${last.overall}`));
  // Hover: a crosshair on the nearest run and its numbers.
  const cross = sv("line", { y1: T, y2: H0 - B, class: "cross", visibility: "hidden" });
  const ring = sv("circle", { r: 5, class: "dot ring", visibility: "hidden" });
  svg.append(cross, ring);
  const tip = el("div", { class: "tip", hidden: "" });
  const wrap = el("div", { class: "trendwrap" }, svg, tip);
  svg.onmousemove = ev => {
    const box = svg.getBoundingClientRect(), px = (ev.clientX - box.left) * W0 / box.width;
    const i = Math.max(0, Math.min(H.length - 1, Math.round((px - L) / ((W0 - L - R) / Math.max(1, H.length - 1)))));
    const e = H[i], x = xs(i), y = ys(e.overall);
    cross.setAttribute("x1", x); cross.setAttribute("x2", x); cross.setAttribute("visibility", "visible");
    ring.setAttribute("cx", x); ring.setAttribute("cy", y); ring.setAttribute("visibility", "visible");
    tip.replaceChildren(el("b", {}, `${e.overall}/100 (${e.grade})`), el("div", { class: "sub" },
      `${e.date}${e.commit ? " · " + e.commit : ""}`), el("div", {}, `${e.findings} findings · ${e.high} high · ${e.critical} critical`),
      el("div", { class: "sub" }, `security ${e.security} · quality ${e.quality} · smells ${e.smells} · debt ${e.debt}`));
    tip.removeAttribute("hidden");
    tip.style.left = `${Math.min(box.width - 200, x * box.width / W0 + 12)}px`;
    tip.style.top = `${y * box.height / H0 - 10}px`;
  };
  svg.onmouseleave = () => { cross.setAttribute("visibility", "hidden"); ring.setAttribute("visibility", "hidden"); tip.setAttribute("hidden", ""); };
  // The same numbers as a table, for screen readers and exact values.
  const table = el("table", { class: "mini", hidden: "" }, el("thead", {}, el("tr", {},
    ...["Date", "Commit", "Overall", "Security", "Quality", "Smells", "Debt", "Findings"].map(h => el("th", {}, h)))),
    el("tbody", {}, ...H.slice().reverse().map(e => el("tr", {}, ...[e.date, e.commit || "—", `${e.overall} ${e.grade}`,
      e.security, e.quality, e.smells, e.debt, e.findings].map(v => el("td", {}, String(v)))))));
  const toggle = el("button", { class: "linkish" }, "Show as table");
  toggle.onclick = () => { const t = table.hasAttribute("hidden"); t ? table.removeAttribute("hidden") : table.setAttribute("hidden", "");
    t ? wrap.setAttribute("hidden", "") : wrap.removeAttribute("hidden"); toggle.textContent = t ? "Show as chart" : "Show as table"; };
  const first = H[0], d = last.overall - H[H.length - 2].overall;
  app.append(el("div", { class: "card trendcard" },
    el("div", { class: "who" }, el("h2", {}, "Trend"), toggle),
    el("div", { class: "sub", style: "margin:-6px 0 8px" },
      `Overall score over ${H.length} recorded runs: ${first.overall} on ${first.date} → ${last.overall} on ${last.date} (${d >= 0 ? "+" : ""}${d} since the run before).`),
    wrap, table));
}

// ---- Change hotspots: complex files that change often ----
const C = S.churn || [];
if (C.length) {
  const top = Math.max(...C.map(c => c.score));
  const list = el("table", { class: "mini" }, el("thead", {}, el("tr", {},
    ...["File", "Commits", "Complexity", "Authors", "Findings", ""].map(h => el("th", {}, h)))),
    el("tbody", {}, ...C.map(c => el("tr", {},
      el("td", { class: "loc mono" }, c.file), el("td", { class: "mono" }, String(c.commits)),
      el("td", { class: "mono" }, String(c.complexity)), el("td", { class: "mono" }, String(c.authors)),
      el("td", { class: "mono" }, String(c.findings)),
      el("td", { style: "width:30%" }, el("div", { class: "meter", title: `commits × complexity = ${c.score}` },
        el("div", { style: `width:${Math.max(2, 100 * c.score / top)}%;background:var(--ink)` })))))));
  app.append(el("div", { class: "card trendcard" }, el("h2", {}, "Change hotspots"),
    el("div", { class: "sub", style: "margin:-6px 0 8px" },
      `Complex files changed often in the last ${S.churn_months} months, ranked by commits × complexity: where bugs tend to come from, and where refactoring pays off most.`),
    list));
}

// ---- Tests and coverage ----
const T = S.tests || {};
if (T.tests || T.coverage || T.mutation || (T.risky || []).length) {
  const pc = p => p >= 80 ? "var(--ok, #2f855a)" : p >= 50 ? "#b7791f" : "#c53030";
  const parts = [el("div", { class: "sub", style: "margin:-6px 0 8px" },
    `${T.tests} test${T.tests === 1 ? "" : "s"} in ${T.test_files} file${T.test_files === 1 ? "" : "s"}` +
    (T.skipped ? ` (${T.skipped} skipped)` : "") +
    (T.functions ? ` · ${T.referenced_percent.toFixed(0)}% of functions are named in tests` : ""))];
  const cv = T.coverage;
  if (cv) {
    parts.push(el("div", { class: "big" }, el("span", { style: `color:${pc(cv.percent)}` }, `${cv.percent.toFixed(1)}%`),
      el("small", {}, ` of ${cv.lines} lines run by the tests` +
        (cv.diff_lines ? ` · changed lines ${cv.diff_percent.toFixed(1)}% (${cv.diff_covered}/${cv.diff_lines})` : "") +
        (cv.files_missing ? ` · ${cv.files_missing} files not in the report` : ""))));
    parts.push(el("div", { class: "meter", style: "margin:6px 0 12px" }, el("div", { style: `width:${cv.percent}%;background:${pc(cv.percent)}` })));
    const low = cv.files.filter(f => f.percent < 100);
    if (low.length) parts.push(el("table", { class: "mini" }, el("thead", {}, el("tr", {},
      ...["Least covered", "Lines", ""].map(h => el("th", {}, h)))),
      el("tbody", {}, ...low.map(f => el("tr", {},
        el("td", { class: "loc mono" }, f.path), el("td", { class: "mono" }, `${f.covered}/${f.lines}`),
        el("td", { style: "width:30%" }, el("div", { class: "meter", title: `${f.percent.toFixed(1)}%` },
          el("div", { style: `width:${Math.max(2, f.percent)}%;background:${pc(f.percent)}` }))))))));
    parts.push(el("div", { class: "sub", style: "margin-top:8px" }, `From ${cv.sources.join(", ")}`));
    if (cv.stale) parts.push(el("div", { class: "uncommitted", style: "margin-top:4px" },
      `The report is older than ${cv.stale} changed file${cv.stale === 1 ? "" : "s"}: regenerate it for accurate numbers.`));
  }
  const M = T.mutation;
  if (M) parts.push(el("div", { class: "sub", style: "margin-top:10px" }, el("b", { style: `color:${pc(M.score)}` }, `${M.score.toFixed(1)}%`),
    ` mutation score: the tests caught ${M.killed} of ${M.killed + M.survived} change${M.killed + M.survived === 1 ? "" : "s"} to the code; ${M.survived} survived (${M.sources.join(", ")})`));
  const R = T.risky || [];
  if (R.length) {
    const top = Math.max(...R.map(r => r.risk));
    parts.push(el("h3", { style: "font-size:13px;margin:16px 0 6px" }, "Riskiest code"));
    parts.push(el("div", { class: "sub", style: "margin:-2px 0 8px" },
      (cv ? "Complexity × the share of the function the tests don't run" : "Complexity × not named in any test") +
      (R.some(r => r.commits) ? " × recent commits." : ".")));
    parts.push(el("table", { class: "mini" }, el("thead", {}, el("tr", {},
      ...["Function", "Complexity", cv ? "Covered" : "Tests", "Commits", ""].map(h => el("th", {}, h)))),
      el("tbody", {}, ...R.map(r => el("tr", {},
        el("td", { class: "loc mono" }, `${r.file}:${r.line} `, el("b", {}, r.name)),
        el("td", { class: "mono" }, String(r.complexity)),
        el("td", { class: "mono" }, r.covered >= 0 ? `${r.covered.toFixed(0)}%` : (r.tested ? "named" : "none")),
        el("td", { class: "mono" }, String(r.commits)),
        el("td", {}, el("div", { class: "meter", title: `risk ${r.risk}` },
          el("div", { style: `width:${Math.max(2, 100 * r.risk / top)}%;background:var(--d)` }))))))));
  }
  app.append(el("div", { class: "card trendcard" }, el("h2", {}, "Tests and coverage"), ...parts));
}

// ---- Scope: findings narrowed to new ones, a branch or an author ----
if (DATA.filters && DATA.filters.scope) {
  app.append(el("div", { class: "scope" }, el("b", {}, "Showing findings "), DATA.filters.scope,
    el("span", { class: "sub" }, " · the scores above cover the whole project")));
}

// ---- Findings table with filters ----
let cat = "all", minSev = "info", q = "", sortKey = "sev", sortDir = 1, person = "all", commit = "";
const CATS = [["all", "All"], ["security", "Security"], ["quality", "Quality"], ["smell", "Code smells"], ["debt", "Tech debt"]];
const catBtns = CATS.map(([k, label]) => {
  // The count is set by render(): findings in this category that pass the other filters.
  const b = el("button", { class: k === "all" ? "on" : "", "data-cat": k }, label);
  b.onclick = () => { cat = k; syncCats(); render(); };
  return b;
});
const syncCats = () => catBtns.forEach(x => x.classList[x.getAttribute("data-cat") === cat ? "add" : "remove"]("on"));
const sel = el("select", { title: "Minimum severity" }, ...SEVS.map(s => el("option", { value: s }, `≥ ${s}`)));
sel.value = "info"; sel.onchange = () => { minSev = sel.value; render(); };
const personSel = el("select", { title: "Contributor" },
  el("option", { value: "all" }, ranked.length ? `All contributors (${ranked.filter(p => p.key !== UNCOMMITTED).length})` : "No git blame"),
  ...ranked.filter(p => p.key !== UNCOMMITTED).sort((a, b) => a.name.localeCompare(b.name))
    .map(p => el("option", { value: p.key }, `${p.name} (${p.n})`)),
  ...(people.has(UNCOMMITTED) ? [el("option", { value: UNCOMMITTED }, `Not committed yet (${people.get(UNCOMMITTED).n})`)] : []),
  ...(unblamed && ranked.length ? [el("option", { value: NOBLAME }, `No blame: untracked or whole-file (${unblamed})`)] : []));
if (!ranked.length) personSel.setAttribute("disabled", "");
personSel.onchange = () => setFilter({ person: personSel.value, commit: "" });
const search = el("input", { type: "search", placeholder: "Filter by file, rule, message, author or commit…" });
search.oninput = () => { q = search.value.toLowerCase(); render(); };
const active = el("div", { class: "active" });
app.append(el("h2", { id: "findings" }, "Findings"), el("div", { class: "filters" }, ...catBtns, sel, personSel, search), active);

function setFilter(f) {
  if ("person" in f) person = f.person || "all";
  if ("commit" in f) commit = f.commit || "";
  personSel.value = person;
  if (typeof history !== "undefined" && typeof location !== "undefined") {
    const h = new URLSearchParams();
    if (person !== "all") h.set("author", person);
    if (commit) h.set("commit", commit);
    history.replaceState(null, "", h.toString() ? `#${h}` : location.pathname + location.search);
  }
  render();
}

const cols = [["sev", "Severity"], ["category", "Category"], ["file", "Location"], ["message", "Finding"], ["blame", "Last change"], ["effort_minutes", "Fix"]];
const thead = el("tr", {}, ...cols.map(([k, label]) => {
  const th = el("th", { class: `k-${k}` }, label);
  th.onclick = () => { sortDir = sortKey === k ? -sortDir : 1; sortKey = k; render(); };
  return th;
}));
const tbody = el("tbody");
app.append(el("table", { class: "findings" },
  el("colgroup", {}, ...cols.map(([k]) => el("col", { class: `c-${k}` }))),
  el("thead", {}, thead), tbody));
app.append(el("footer", {}, `Generated by sift ${DATA.version}. Suppress a line with a "sift:ignore" comment.`));

function blameCell(f) {
  const td = el("td", { class: "change" });
  if (!f.blame) { td.append(el("span", { class: "sub" }, "—")); return td; }
  if (!f.blame.commit) { td.append(el("span", { class: "uncommitted" }, "not committed yet")); return td; }
  const b = f.blame;
  const hash = el("button", { class: "hash mono", title: `Filter to commit ${b.commit}: ${b.summary}` }, b.commit);
  hash.onclick = () => setFilter({ commit: b.commit });
  const line1 = el("div", {}, hash);
  const url = commitUrl(b.sha || b.commit);
  if (url) line1.append(" ", el("a", { href: url, target: "_blank", rel: "noopener", title: "Open the commit", class: "ext" }, "↗"));
  const author = el("button", { class: "linkish", title: `${b.email} · filter to their findings` }, b.author);
  author.onclick = () => setFilter({ person: who(f), commit: "" });
  td.append(line1, el("div", {}, author, el("span", { class: "sub" }, ` · ${b.date}`)),
    el("div", { class: "summary", title: b.summary }, b.summary));
  return td;
}

const rank = s => SEVS.length - SEVS.indexOf(s);
function render() {
  const min = rank(minSev);
  // Every filter but the category; the category buttons count within this.
  const passing = F.filter(f => rank(f.severity) >= min &&
    (person === "all" || who(f) === person) &&
    (!commit || (f.blame && f.blame.commit === commit)) &&
    (!q || `${f.file} ${f.rule} ${f.message} ${f.snippet} ${f.blame ? `${f.blame.author} ${f.blame.email} ${f.blame.commit} ${f.blame.summary}` : ""}`.toLowerCase().includes(q)));
  CATS.forEach(([k, label], i) => {
    const n = k === "all" ? passing.length : passing.filter(f => f.category === k).length;
    catBtns[i].replaceChildren(document.createTextNode(`${label} ${n}`));
  });
  let rows = passing.filter(f => cat === "all" || f.category === cat);
  const key = f => sortKey === "sev" ? -rank(f.severity) : sortKey === "file" ? `${f.file}:${String(f.line).padStart(7, "0")}` :
    sortKey === "blame" ? (f.blame ? f.blame.date || "9999" : "") : f[sortKey];
  rows.sort((a, b) => { const x = key(a), y = key(b); return (x < y ? -1 : x > y ? 1 : 0) * sortDir; });

  active.replaceChildren();
  const chip = (label, clear) => { const b = el("button", { class: "chip" }, label, " ✕"); b.onclick = clear; return b; };
  if (person !== "all") {
    const p = people.get(person);
    active.append(chip(person === NOBLAME ? "No blame" : `Contributor: ${p ? p.name : person}`, () => setFilter({ person: "all" })));
  }
  if (commit) {
    const f0 = F.find(f => f.blame && f.blame.commit === commit);
    active.append(chip(`Commit ${commit}${f0 ? ` · ${f0.blame.summary.slice(0, 60)}` : ""}`, () => setFilter({ commit: "" })));
  }
  if (person !== "all" || commit) active.append(el("span", { class: "sub" }, `${rows.length} of ${F.length} findings`));

  tbody.replaceChildren();
  if (!rows.length) { tbody.append(el("tr", {}, el("td", { colspan: "6", class: "empty" }, "No findings match."))); return; }
  for (const f of rows.slice(0, 2000)) {
    const msg = el("td", {}, f.message, " ", el("span", { class: "rule" }, f.rule));
    if (f.snippet && f.line) msg.append(el("div", { class: "snip mono" }, f.snippet.slice(0, 240)));
    tbody.append(el("tr", {},
      el("td", {}, el("span", { class: "sev" }, el("span", { class: `dot s-${f.severity}` }), f.severity)),
      el("td", { class: "k-category" }, f.category),
      el("td", { class: "loc mono" }, f.line ? `${f.file}:${f.line}` : f.file),
      msg,
      blameCell(f),
      el("td", { class: "mono k-effort_minutes" }, dur(f.effort_minutes))));
  }
}

// Restore a filter from the URL (#author=...&commit=...), so filtered views can be shared.
if (typeof location !== "undefined" && location.hash.length > 1) {
  const h = new URLSearchParams(location.hash.slice(1));
  setFilter({ person: h.get("author") || "all", commit: h.get("commit") || "" });
} else {
  render();
}
</script>
</body>
</html>
"""

/// The full HTML document, with the JSON report embedded.
pub fn render(report_json: str): str = HEAD + report_json.replace("</", "<\\/") + TAIL
