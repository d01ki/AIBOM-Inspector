"use strict";
// Every value from the store goes through esc() or el.textContent: names and code lines
// come from scanned repositories.

const view = document.getElementById("view");
const esc = (value) => String(value ?? "").replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const enc = encodeURIComponent;
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const COLLECTION = {
  not_collected: ["Not collected", "warn"],
  findings_not_recorded: ["Findings not recorded", "warn"],
  incomplete: ["Partly analyzed", "warn"],
  complete: ["Analyzed", "good"],
};
const STATE = {
  open: ["Open", "bad"], unconfirmed: ["Gone, not confirmed", "warn"], resolved: ["Resolved", "good"],
};
const REASON = {
  files_not_analyzed: "the latest scan could not analyze some files",
  findings_not_recorded: "the latest result was sent without findings",
  rule_ignored: "the latest scan ignored this rule",
  vulnerabilities_not_looked_up: "the latest scan did not look up vulnerabilities completely",
  model_not_looked_up: "the latest scan did not read the model's page",
  less_was_searched: "the latest scan left more out by its settings",
};

let request = 0;
async function load(path) {
  const response = await fetch(path, { headers: { Accept: "application/json" } });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = typeof body.detail === "string" ? body.detail : `HTTP ${response.status}`;
    throw new Error(detail);
  }
  return body;
}

const when = (iso) => iso ? `<time datetime="${esc(iso)}">${esc(new Date(iso).toLocaleString())}</time>` : "–";
const badge = ([text, kind]) => `<span class="state ${kind}">${esc(text)}</span>`;
const severity = (name, text) => `<span class="sev" data-severity="${esc(name)}">${esc(text ?? name)}</span>`;
const assetLink = (project, id, name) =>
  `<a href="#/assets/${enc(project)}/${enc(id)}">${esc(name)}</a>`;
const environmentLink = (project, environment, text) =>
  `<a href="#/findings/${enc(project)}/${enc(environment)}">${esc(text ?? environment)}</a>`;

function table(heads, rows, empty) {
  const body = rows.length ? rows.map((cells) => `<tr>${cells.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")
    : `<tr><td class="empty" colspan="${heads.length}">${esc(empty)}</td></tr>`;
  return `<div class="tablewrap" tabindex="0"><table><thead><tr>${
    heads.map((h) => `<th scope="col">${esc(h)}</th>`).join("")}</tr></thead><tbody>${body}</tbody></table></div>`;
}

function place(item, template) {
  const lines = item.line_start === item.line_end ? item.line_start : `${item.line_start}-${item.line_end}`;
  const text = `<code>${esc(item.file)}:${lines}</code>`;
  const url = (template || "").replace("{path}", () => item.file.split("/").map(enc).join("/"))
    .replace("{line}", item.line_start);
  return /^https:\/\//i.test(url)
    ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>` : text;
}
function evidence(items, template, total) {
  if (!items.length) return '<p class="muted">No place recorded.</p>';
  const more = (total ?? items.length) - items.length;
  return `<ul class="evidence-list">${items.map((item) =>
    `<li>${place(item, template)} <code>${esc(item.snippet)}</code></li>`).join("")}</ul>${
    more > 0 ? `<p class="muted">${more} more places are not shown.</p>` : ""}`;
}

const UNKNOWN = '<span class="muted">unknown</span>';
// A scan that could not read everything has found at least this much.
const known = (row, value) => row.collection === "incomplete" ? `at least ${esc(value)}` : esc(value);

function openCounts(row) {
  if (row.open === null) return UNKNOWN;
  const found = SEVERITIES.filter((s) => row.open[s]);
  return found.length ? found.map((s) => severity(s, `${row.open[s]} ${s}`)).join(" ") : known(row, 0);
}

async function overview() {
  const data = await load("/api/overview");
  const rows = data.environments.map((row) => [
    `<strong>${esc(row.project)}</strong><span class="sub">${
      row.environment === null ? "no environment" : environmentLink(row.project, row.environment)}</span>`,
    badge(COLLECTION[row.collection]) + (row.last_job === "failed"
      ? `<span class="sub">latest job failed: ${esc(row.last_job_reason)}</span>` : ""),
    when(row.scanned_at),
    openCounts(row),
    row.open === null && !row.unconfirmed ? UNKNOWN : esc(row.unconfirmed),
    row.open === null ? UNKNOWN : esc(row.reappeared),
    row.components === null ? UNKNOWN : known(row, row.components),
  ]);
  return `<h1>Projects</h1>
    <p class="muted">“Unknown” means that nobody looked. It is not zero.</p>
    ${table(["Project", "Latest scan", "Scanned", "Open findings", "Gone, not confirmed", "Came back", "Components"],
      rows, "No projects yet. Add a result with: aibom store push")}`;
}

const TYPES = ["model", "dataset", "prompt", "agent", "service", "tool", "package"];
async function assets(_parts, query) {
  const asked = new URLSearchParams();
  for (const [key, value] of query) if (value && key !== "unowned") asked.set(key, value);
  if (query.get("unowned")) asked.set("owner", "");
  const data = await load(`/api/assets?${asked}`);
  const option = (name, values, all) => `<div><label for="f-${name}">${esc(all)}</label><select id="f-${name}" name="${name}">
    <option value="">Any</option>${values.map((v) =>
    `<option${query.get(name) === v ? " selected" : ""}>${esc(v)}</option>`).join("")}</select></div>`;
  const text = (name, label, wide) => `<div${wide ? ' class="wide"' : ""}><label for="f-${name}">${esc(label)}</label>
    <input type="search" id="f-${name}" name="${name}" maxlength="200" value="${esc(query.get(name))}"></div>`;
  const rows = data.assets.map((row) => [
    `${assetLink(row.project, row.asset_id, row.name)}<span class="sub">${esc(row.type)}</span>`,
    esc(row.project),
    row.environments.map((e) => esc(e)).concat(row.unconfirmed.map((e) => `${esc(e)} <span class="muted">(not confirmed)</span>`))
      .join(", ") || '<span class="muted">in no latest scan</span>',
    row.owner ? esc(row.owner) : '<span class="muted">none</span>',
    row.criticality ? severity(row.criticality) : '<span class="muted">not set</span>',
  ]);
  return `<h1>Assets</h1><form class="filters" id="filters">
    ${text("q", "Name contains", true)}${text("project", "Project")}${text("environment", "Environment")}
    ${option("type", TYPES, "Type")}${option("criticality", SEVERITIES.slice(0, 4), "Criticality")}
    ${text("owner", "Owner")}${option("unowned", ["yes"], "Without owner")}
    <div><button type="submit">Search</button></div></form>
    <p class="muted">${data.total} found${data.total > data.assets.length ? `, the first ${data.assets.length} are shown` : ""}.</p>
    ${table(["Asset", "Project", "Environments", "Owner", "Criticality"], rows, "Nothing stored matches.")}`;
}

function findingRows(items, templates, project) {
  return items.map((item) => {
    const f = item.finding;
    const about = item.asset_id ? assetLink(project, item.asset_id, f.entity_name ?? item.asset_id) : esc(f.entity_name);
    const history = [`first seen ${when(item.first_seen)}`, `last seen ${when(item.last_seen)}`];
    if (item.resolved_at) history.push(`gone since ${when(item.resolved_at)}`);
    if (item.reappeared) history.push(`<strong>came back ${item.reappeared}×</strong>`);
    return [
      badge(STATE[item.state]) + (item.reason ? `<span class="sub">${esc(REASON[item.reason] ?? item.reason)}</span>` : ""),
      severity(f.severity),
      `<details><summary>${esc(f.rule_id)}: ${esc(f.title)}</summary><p>${esc(f.description)}</p>
        <p><strong>What to do:</strong> ${esc(f.remediation)}</p>${evidence(f.source_evidence, templates[item.last_run])}</details>
        ${about ? `<span class="sub">${about}</span>` : ""}`,
      history.join("<br>"),
    ];
  });
}
const FINDING_HEADS = ["State", "Severity", "Finding", "History"];

async function findings([project, environment]) {
  const base = `/api/projects/${enc(project)}`;
  const [data, runs] = await Promise.all([
    load(`${base}/findings?environment=${enc(environment)}`), load(`${base}/runs?environment=${enc(environment)}`),
  ]);
  const notes = [];
  if (data.collection === "not_collected") notes.push("Nothing was scanned here yet, so nothing is known about findings.");
  if (data.collection === "findings_not_recorded") notes.push("The latest result has no findings because it was sent without them (scan with --with-findings).");
  if (data.collection === "incomplete") notes.push("The latest scan could not analyze some files. Findings that are gone are not confirmed as resolved.");
  if (data.truncated) notes.push(`The history goes back ${data.runs} runs; older ones are stored but not counted here.`);
  const runRows = runs.map((run) => [
    when(run.scanned_at), `<code>${esc(run.run_id)}</code>`, badge(COLLECTION[run.complete ? "complete" : "incomplete"]),
    run.findings === null ? '<span class="muted">not recorded</span>' : esc(run.findings), esc(run.components),
    run.commit ? `<code>${esc(run.commit.slice(0, 12))}</code>` : "–",
  ]);
  return `<p class="crumbs"><a href="#/">Projects</a></p><h1>${esc(project)} / ${esc(environment)}</h1>
    ${notes.map((n) => `<p class="note">${esc(n)}</p>`).join("")}
    <h2>Findings</h2>${table(FINDING_HEADS, findingRows(data.findings, data.source_url_templates, project),
      data.collection === "complete" ? "No findings in the stored scans." : "No findings known.")}
    <h2>Scans</h2>${table(["Scanned", "Run", "State", "Findings", "Components", "Commit"], runRows, "Not collected.")}`;
}

async function asset([project, id]) {
  const data = await load(`/api/projects/${enc(project)}/assets/${enc(id)}`);
  const versions = data.versions.map((v) => [
    v.declared ? `<code>${esc(JSON.stringify(v.declared))}</code>` : '<span class="muted">content not known</span>',
    when(v.first_seen), when(v.last_seen),
  ]);
  const places = data.places.map((p) => `<h2>${esc(p.environment)}</h2>
    ${p.latest ? "" : '<p class="note">The latest scan of this environment does not show this asset. Below is the last one that did.</p>'}
    <p class="muted">Scan of ${when(p.scanned_at)}, <code>${esc(p.run_id)}</code></p>
    <h3>Where it is</h3>${evidence(p.evidence, p.source_url_template, p.evidence_total)}
    <h3>Connected to</h3>${table(["Relation", "Asset", "Evidence"], p.related.map((r) => [
      `${r.direction === "uses" ? "this → " : "→ this "}<span class="sub">${esc(r.kind)}</span>`,
      `${assetLink(data.project, r.asset_id, r.name)}<span class="sub">${esc(r.type)}</span>`,
      evidence(r.evidence, p.source_url_template)]), "No relation found in the code.")}
    <h3>Findings</h3>${table(FINDING_HEADS, findingRows(data.findings[p.environment] ?? [],
      Object.fromEntries((data.findings[p.environment] ?? []).map((f) => [f.last_run,
        f.last_run === p.run_id ? p.source_url_template : null])), data.project), "None known about this asset.")}`);
  return `<p class="crumbs"><a href="#/assets">Assets</a></p><h1>${esc(data.name)}</h1>
    <p>${esc(data.type)} in ${esc(data.project)} · owner: ${data.owner ? esc(data.owner) : "none"} · criticality: ${
    data.criticality ? severity(data.criticality) : "not set"}</p>
    <p class="muted"><code>${esc(data.asset_id)}</code></p>${places.join("")}
    <h2>Declared versions</h2>${table(["Declared", "First seen", "Last seen"], versions, "None.")}`;
}

const ROUTES = { "": overview, assets, findings };
async function show() {
  const mine = ++request;
  const [path, query = ""] = location.hash.replace(/^#\/?/, "").split("?");
  let html;
  let parts = [];
  try {
    parts = path.split("/").map(decodeURIComponent);
    const page = parts[0] === "assets" && parts.length === 3 ? asset
      : parts[0] === "findings" && parts.length !== 3 ? null : ROUTES[parts[0]];
    html = page ? await page(parts.slice(1), new URLSearchParams(query)) : "<h1>No such page</h1>";
  } catch (error) {
    html = `<h1>Not available</h1><p class="note">${esc(error.message)}</p>`;
  }
  if (mine !== request) return;  // the reader went on
  view.innerHTML = html;
  const section = parts[0] === "assets" ? "assets" : "overview";
  for (const link of document.querySelectorAll("[data-nav]")) {
    if (link.dataset.nav === section) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  const form = document.getElementById("filters");
  if (form) form.addEventListener("submit", (event) => {
    event.preventDefault();
    const chosen = new URLSearchParams([...new FormData(form)].filter(([, value]) => value));
    const next = `#/assets?${chosen}`;
    if (location.hash === next) show(); else location.hash = next;
  });
}
window.addEventListener("hashchange", () => { show().then(() => view.focus({ preventScroll: true })); scrollTo(0, 0); });
load("/api/overview").then((data) => {
  document.getElementById("organization").textContent = data.organization;
}).catch(() => {});
show();
