"use strict";
const $ = (id) => document.getElementById(id);

// The backend serves this page, so the API lives at this page's origin.
// Static hosting (e.g. GitHub Pages) can point elsewhere via ?api=https://host.
const API_BASE_KEY = "aibom.apiBase";

// localStorage throws in some privacy modes; a saved backend is a convenience,
// never a requirement.
function storedApiBase() {
  try {
    return localStorage.getItem(API_BASE_KEY) || "";
  } catch (_) {
    return "";
  }
}

function storeApiBase(value) {
  try {
    if (value) localStorage.setItem(API_BASE_KEY, value);
    else localStorage.removeItem(API_BASE_KEY);
  } catch (_) { /* nothing to do: the address still applies to this page load */ }
}

// Only an address the visitor chose (saved under Advanced) is used. A shared
// link's ?api= is offered, never applied silently: otherwise anyone could send
// a link that routes the visitor's repository URL to their own server and shows
// whatever "results" that server returns.
let apiOverride = storedApiBase();
const linkedApi = (new URLSearchParams(location.search).get("api") || "").trim()
  .replace(/\/$/, "");

function apiBase() {
  if (apiOverride) return apiOverride.replace(/\/$/, "");
  return /^https?:$/.test(location.protocol) && location.host
    ? location.origin : "http://localhost:8000";
}

// Raised when the address we are talking to is not an AIBOM Inspector backend
// (a static host answering with HTML, or nothing listening at all). The UI
// reacts by asking for a backend address instead of printing "HTTP 404".
class BackendUnavailable extends Error {}

let lastRequest = null;
let lastResult = null;
let scannerVersion = "";

// Escapes for text *and* quoted attribute values. Scanned repositories control
// names and file paths (a file may be called `a" onfocus="...`), and many of
// them land in attributes, so quotes must be escaped too.
const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
function esc(s) {
  return (s == null ? "" : String(s)).replace(/[&<>"']/g, (c) => ESC[c]);
}
// Links built from response data (forge URLs, advisory URLs) open only as
// http(s). Escaping alone would still let a javascript: or data: URL through.
function safeHref(u) {
  return typeof u === "string" && /^https?:\/\//i.test(u.trim()) ? u.trim() : null;
}
function evLoc(ev) {
  if (!ev) return "";
  return ev.line_start === ev.line_end ? `${ev.file}:${ev.line_start}`
    : `${ev.file}:${ev.line_start}-${ev.line_end}`;
}

// Every icon is a symbol of the sprite in index.html.
function icon(name, cls) {
  return `<svg class="icon${cls ? " " + cls : ""}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
}
// One number of an overview. `value` is a word when there is no number to give:
// "not evaluated" must never look like a zero.
function metric(label, value, note, bad) {
  const word = typeof value !== "number";
  return `<p class="metric-label">${esc(label)}</p>`
    + `<p class="metric-value${word ? " is-word" : ""}">${esc(value)}</p>`
    + (note ? `<p class="metric-note">${esc(note)}</p>` : "")
    + (bad ? `<span class="visually-hidden">Needs attention</span>` : "");
}
const metricBox = (label, value, note, bad) =>
  `<div class="metric${bad ? " is-bad" : ""}">${metric(label, value, note, bad)}</div>`;
function setMetric(id, label, value, note, bad) {
  $(id).className = "metric" + (bad ? " is-bad" : "");
  $(id).innerHTML = metric(label, value, note, bad);
}
const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;

function usageLabel(usage) {
  if (!usage) return "—";
  const states = ["declared", "imported", "instantiated", "invoked"]
    .filter(name => usage[name]);
  states.push("reachable:" + (usage.reachable || "unknown"));
  return states.join(" → ");
}
function setStatus(msg, isErr) {
  const s = $("status"); s.textContent = msg; s.className = "status" + (isErr ? " err" : "");
}

function repoLabel(repo) {
  // "built-in://impact-demo" is a bundled fixture, not somebody's repository.
  if (typeof repo === "string" && repo.startsWith("built-in://")) {
    return "Bundled sample";
  }
  try {
    const url = new URL(repo);
    const parts = url.pathname.replace(/\.git$/, "").split("/").filter(Boolean);
    return parts.length >= 2 ? `${parts[parts.length - 2]} / ${parts[parts.length - 1]}`
      : (parts[0] || url.hostname);
  } catch (_) {
    return repo;
  }
}

function isRepositoryUrl(value) {
  try {
    const url = new URL(value);
    return (url.protocol === "https:" || url.protocol === "http:") && Boolean(url.hostname);
  } catch (_) {
    return false;
  }
}

const ACTION_BUTTONS = ["scan"];
const SCAN_EXPORTS = ["download", "downloadCdx", "downloadSarif", "downloadInventory"];

function setExportsEnabled(enabled) {
  for (const id of SCAN_EXPORTS) $(id).disabled = !enabled;
}

function showResultBody() {
  $("resultsArea").hidden = false;
  $("scanResult").hidden = false;
  $("results").hidden = false;
  placeDemo();
}

// One busy/error/scroll path for every analysis the panel can start. The
// previous result stays on screen until a new one has arrived, and a failed or
// cancelled run never wipes it.
let activeScan = null;

// Stage ids sent by /api/scan/stream, in the order the backend runs them.
const STAGES = {
  clone: "Fetch the repository",
  collect: "Read files and manifests",
  lockfiles: "Resolve lockfiles",
  link: "Link components",
  resolve: "Fetch Hugging Face metadata",
  risk: "Evaluate rules",
  vulns: "Look up known vulnerabilities (OSV)",
  agents: "Analyze agent paths",
  report: "Build the result",
};

// Each reported stage becomes a step; earlier ones are marked done.
function showStage(id, seen) {
  seen.push(id);
  const label = (s) => STAGES[s] || s;
  $("progressStage").textContent = label(id) + "…";
  const list = $("progressSteps");
  list.hidden = false;
  list.innerHTML = seen.map((s, i) => {
    const done = i < seen.length - 1;
    return `<li class="${done ? "done" : "current"}"${done ? "" : ' aria-current="step"'}>`
      + `${done ? "✓ " : ""}${esc(label(s))}</li>`;
  }).join("");
}

async function runAnalysis(button, busyLabel, spec) {
  const original = button.textContent;
  ACTION_BUTTONS.forEach((id) => { $(id).disabled = true; });
  button.textContent = busyLabel;
  $("scanSection").setAttribute("aria-busy", "true");
  const hadResult = !$("results").hidden;
  const stale = $("staleNote");
  stale.hidden = !hadResult;
  stale.textContent = "Showing the previous result while the new analysis runs.";
  setStatus(spec.status, false);
  const controller = new AbortController();
  activeScan = controller;
  const started = Date.now();
  $("progressStage").textContent = spec.progress;
  const seen = [];
  const progress = { streamed: false, stage: (id) => showStage(id, seen) };
  $("progressSteps").hidden = true;
  $("progressSteps").innerHTML = "";
  const tick = () => {
    $("progressElapsed").textContent = Math.floor((Date.now() - started) / 1000) + " s elapsed";
  };
  tick();
  $("progress").hidden = false;
  const timer = setInterval(tick, 1000);
  try {
    const data = await spec.request(controller.signal, progress);
    lastRequest = spec.requestInfo;
    spec.render(data);
    stale.hidden = true;
    const behavior = window.matchMedia("(prefers-reduced-motion: reduce)").matches
      ? "auto" : "smooth";
    $("results").scrollIntoView({ behavior, block: "start" });
    $("results").focus({ preventScroll: true });
  } catch (e) {
    const keep = hadResult ? " The previous result is still shown below." : "";
    if (e.name === "AbortError") {
      setStatus((progress.streamed
        ? "Cancelled. The backend stops the analysis before its next step."
        : "Cancelled. The page stopped waiting; the backend may still finish and "
          + "discard the work.") + keep, false);
    } else {
      const missing = e instanceof BackendUnavailable;
      setStatus(spec.failure + ": " + e.message + keep, true);
      if (missing) showApiEndpointField();
    }
    stale.textContent = "Showing the previous result: the latest analysis did not complete.";
  } finally {
    clearInterval(timer);
    $("progress").hidden = true;
    $("progressSteps").hidden = true;
    activeScan = null;
    ACTION_BUTTONS.forEach((id) => { $(id).disabled = false; });
    button.textContent = original;
    $("scanSection").removeAttribute("aria-busy");
  }
}

const EXAMPLE_REPOSITORY = "https://github.com/openai/openai-quickstart-python";

// The bundled sample scan (?demo=1): the last step of the page's one demo.
function runDemo() {
  showView("analyze");
  const info = { repo_url: "built-in://impact-demo", resolve: false, api: apiBase(), demo: true };
  return runAnalysis($("scan"), "Analyzing…", {
    status: "Scanning the bundled sample app (offline)…",
    progress: "Static analysis of the bundled sample (no clone, no network)",
    failure: "The bundled sample scan could not be completed",
    requestInfo: info,
    request: (signal) => postJson(apiBase() + "/api/demo", null, signal),
    render: (data) => {
      renderScan(data);
      setStatus("", false);
    },
  });
}

// Proof-of-work line: what the scan actually read, and how long each step took.
function statsLine(repo, st) {
  if (!st) return "Scanned " + repo + ".";
  const kb = st.bytes_scanned >= 1048576
    ? (st.bytes_scanned / 1048576).toFixed(1) + " MB"
    : Math.max(1, Math.round(st.bytes_scanned / 1024)) + " KB";
  let msg = `Read ${st.files_scanned} files (${kb})`;
  const parts = [];
  if (st.clone_ms != null) parts.push(`clone ${(st.clone_ms / 1000).toFixed(1)}s`);
  if (st.duration_ms != null) parts.push(`scan ${(st.duration_ms / 1000).toFixed(1)}s`);
  const read = st.manifests_parsed || [];
  if (read.length) {
    msg += ` · manifests: ${read.slice(0, 4).join(", ")}${read.length > 4 ? ` +${read.length - 4}` : ""}`;
  }
  if (parts.length) msg += ` · ${parts.join(" + ")}`;
  return msg;
}

// Source files covered by each analysis. The counts come from the API; a feature
// with nothing in scope is N/A, never 0% or 100%.
function coverageCell(c) {
  if (!c) return "N/A";
  const detail = ["partial", "unsupported", "failed", "excluded"]
    .filter(k => c[k]).map(k => `${c[k]} ${k}`).join(", ");
  const share = c.ratio == null ? "N/A" : `${Math.floor(c.ratio * 100 + 1e-9)}% of ${c.eligible}`;
  return esc(share) + (detail ? ` <span class="muted">(${esc(detail)})</span>` : "");
}

function coverageTable(coverage) {
  if (!coverage || !(coverage.rows || []).length) return "";
  const features = ["component_detection", "path_analysis"];
  const cells = list => features.map(f =>
    `<td>${coverageCell(list.find(c => c.feature === f))}</td>`).join("");
  const languages = [...new Set(coverage.rows.map(r => r.language))];
  const body = languages.map(l => `<tr><td>${esc(l).replace("/", "/<wbr>")}</td>`
    + `${cells(coverage.rows.filter(r => r.language === l))}</tr>`).join("");
  return `<div class="coverage"><div class="tablewrap"><table><thead><tr><th>Language</th><th>Component detection</th>`
    + `<th>Path analysis</th></tr></thead><tbody>${body}<tr><td><strong>All</strong></td>`
    + `${cells(coverage.totals || [])}</tr></tbody></table></div>`
    + `<p class="caption">${esc(coverage.note)}</p></div>`;
}

function scan() {
  const repoInput = $("repo");
  const repo = repoInput.value.trim();
  const ref = $("repoRef").value.trim();
  if (!isRepositoryUrl(repo)) {
    repoInput.setAttribute("aria-invalid", "true");
    setStatus(repo
      ? "Enter a complete repository URL, including https://."
      : "Enter a repository URL to start the analysis.", true);
    repoInput.focus();
    return Promise.resolve();
  }
  repoInput.removeAttribute("aria-invalid");
  const info = { repo_url: repo, ref: ref || null, resolve: true, api: apiBase() };
  return runAnalysis($("scan"), "Analyzing…", {
    status: "Analyzing " + repoLabel(repo) + (ref ? " at " + ref : "") + "…",
    progress: "Waiting for the backend",
    failure: "The analysis could not be completed",
    requestInfo: info,
    request: async (signal, progress) => {
      const body = { repo_url: repo, ref: ref || null, resolve: true };
      const streamed = await postStream(apiBase() + "/api/scan/stream", body, signal, progress);
      if (streamed !== NO_STREAM) return streamed;
      // An older backend without the stream endpoint: one request, no stages.
      $("progressStage").textContent = "This backend does not report its steps. It clones "
        + "the repository, reads supported files, looks up advisories and builds the report; "
        + "step timings are shown when it finishes.";
      return postJson(apiBase() + "/api/scan", body, signal);
    },
    render: (data) => {
      renderScan(data);
      setStatus("Analysis complete.", false);
    },
  });
}

function renderScan(d) {
  lastResult = d;
  showResultBody();
  setExportsEnabled(true);
  const repo = d.repo_url || (lastRequest && lastRequest.repo_url);
  $("resultRepoName").textContent = repoLabel(repo);
  $("resultMeta").textContent = statsLine(repo, d.stats);
  $("resultProvenance").innerHTML = provenanceHtml(d.metadata || {});
  for (const id of ["findingSearch", "inventorySearch", "depsSearch"]) $(id).value = "";
  for (const id of ["severityFilter", "typeFilter", "reachFilter", "depsFilter"]) $(id).value = "all";

  renderSummary(d);
  renderScore(d);
  renderFindings(d);
  renderDependencies(d.dependencies);
  $("showPackages").checked = false;
  renderUsageMap();
  renderAffectedForm(d.usage_starts || []);
  renderInventory(d);
  renderMinimumElements(d.minimum_elements, d);
  renderAgentSecurity(d.agent_security, d.inventory);
  renderDataFlows(d.data_flows);
  selectTab("graph");
  filterFindings();
  filterInventory();
  filterDeps();
}

function provenanceHtml(meta) {
  const parts = [];
  if (meta.ref) parts.push(`ref <code>${esc(meta.ref)}</code>`);
  if (meta.commit) {
    const tree = meta.source_url_template
      ? safeHref(meta.source_url_template.replace("{path}", "").replace(/#.*$/, "")) : null;
    const short = esc(meta.commit.slice(0, 12));
    parts.push(tree
      ? `commit <a href="${esc(tree)}" target="_blank" rel="noopener noreferrer"><code>${short}</code></a>`
      : `commit <code>${short}</code>`);
  } else if (!String(meta.target || "").startsWith("built-in://")) {
    parts.push("commit not recorded");
  }
  if (meta.tool_version) parts.push(`aibom ${esc(meta.tool_version)}`);
  if (meta.created_at) {
    const when = new Date(meta.created_at);
    const stamp = esc(isNaN(when) ? meta.created_at
      : when.toISOString().replace("T", " ").slice(0, 16) + " UTC");
    // The bundled sample is analyzed once per server process and reused, so
    // its time is when that happened, not now. Say so rather than restamp it.
    parts.push(String(meta.target || "").startsWith("built-in://")
      ? `sample analyzed ${stamp} (result reused; the bundled sample does not change)`
      : "analyzed " + stamp);
  }
  return parts.join(" · ");
}

// A file:line that opens the analyzed commit on the forge, when one is known.
function srcLink(ev) {
  const meta = (lastResult && lastResult.metadata) || {};
  return ev ? forgeLink(ev, evLoc(ev), meta.source_url_template) : "";
}
function forgeLink(ev, text, template) {
  if (!template || !ev.file || ev.file.startsWith("<")) return `<code>${esc(text)}</code>`;
  // Without a line (a place inside a JSON file) the link opens the file, not its first line.
  if (!ev.line_start) template = template.replace(/#.*$/, "");
  const href = safeHref(template
    .replace("{path}", ev.file.split("/").map(encodeURIComponent).join("/"))
    .replace("{line}", String(ev.line_start || 1)));
  if (!href) return `<code>${esc(text)}</code>`;
  return `<a class="src" href="${esc(href)}" target="_blank" rel="noopener noreferrer">`
    + `<code>${esc(text)}</code></a>`;
}

const ELEMENT_STATUS = {
  satisfied: { label: "filled", mark: "ok" },
  partial: { label: "partly filled", mark: "medium" },
  declared_unknown: { label: "declared unknown", mark: "info" },
  missing: { label: "missing", mark: "high" },
};
const ELEMENT_ORIGIN = {
  carried_over: "2021", updated_2026: "2026 updated", new_2026: "2026 new",
};

// CISA 2026 SBOM minimum elements: field coverage, declared unknowns and the
// machine check are three different statements, shown apart.
function renderMinimumElements(report, d) {
  const body = document.querySelector("#elements tbody");
  if (!body) return;
  if (!report || !report.elements) {
    $("elementsSummary").innerHTML = "";
    $("elementsNote").textContent = "";
    body.innerHTML = `<tr><td colspan="5" class="empty">No SBOM field report was returned.</td></tr>`;
    return;
  }
  const s = report.summary || {};
  const inventory = ((d && d.inventory && d.inventory.entities) || []).length;
  const rows = Math.max(0, ...report.elements.map(el => el.applicable || 0));
  const denominator = rows === inventory + 1
    ? ` Component counts cover ${rows} components: the ${inventory} inventory entries plus the `
      + "scanned repository itself (the SBOM's primary component)."
    : rows ? ` Component counts cover ${rows} components.` : "";
  $("elementsSummary").innerHTML = metricBox("Filled", s.satisfied, `of ${s.total} fields`)
    + metricBox("Partly filled", s.partial, "some components only")
    + metricBox("Declared unknown", s.declared_unknown, "stated as unknown in the file")
    + metricBox("Missing", s.missing, "empty without a declaration", s.missing > 0);
  $("elementsNote").textContent = `Machine check: ${report.conformant ? "passed" : "failed"}. `
    + (report.conformant
      ? "Every field is filled or explicitly declared unknown. That is not completeness: "
        + `${s.satisfied} of ${s.total} fields are fully filled.`
      : `${s.missing} field(s) are empty without an explicit declaration.`) + denominator;
  body.innerHTML = report.elements.map(el => {
    const status = ELEMENT_STATUS[el.status] || ELEMENT_STATUS.missing;
    let coverage = el.applicable > 1 ? `${el.present}/${el.applicable}`
      : (el.present ? "yes" : "no");
    if (el.declared_unknown) coverage += ` <span class="muted">+${el.declared_unknown} declared unknown</span>`;
    const detail = el.status === "satisfied" ? el.description : el.remediation;
    const gaps = (el.undeclared_gaps || []).length
      ? `<br><span class="muted">undeclared: ${esc(el.undeclared_gaps.slice(0, 5).join(", "))}</span>`
      : "";
    return `<tr><td><span class="sev" data-severity="${status.mark}">`
      + `${esc(status.label)}</span></td>`
      + `<td>${esc(el.name)}<br><span class="muted">${esc(detail)}</span>${gaps}</td>`
      + `<td>${esc(ELEMENT_ORIGIN[el.origin] || el.origin)}</td>`
      + `<td>${coverage}</td><td><code>${esc(el.cyclonedx_path)}</code></td></tr>`;
  }).join("");
}

function renderScore(d) {
  const sc = d.score;
  const scope = d.analysis_scope || {};
  if (!sc || !scope.production_ai_components) {
    $("scoreBrief").textContent = "· not scored: no production AI components";
    $("scoreNum").textContent = "—";
    $("scoreGrade").textContent = "not scored";
    $("cats").innerHTML = "<span class='muted'>Nothing to score in production code.</span>";
    $("chips").innerHTML = "";
    return;
  }
  $("scoreBrief").textContent = `· ${sc.overall} / 100, grade ${sc.grade}`;
  $("scoreNum").textContent = sc.overall;
  $("scoreGrade").textContent = `/ 100 · grade ${sc.grade}`;
  $("cats").innerHTML = sc.categories.map(c => {
    const category = c.category.charAt(0).toUpperCase() + c.category.slice(1);
    return `<div class="cat"><div class="r"><span>${esc(category)}</span>`
      + `<span>${c.score} · ${c.finding_count} finding(s)</span></div>`
      + `<div class="bar"><span style="width:${c.score}%"></span></div></div>`;
  }).join("");
  $("chips").innerHTML = ["critical", "high", "medium", "low", "info"].map(s => {
    const n = sc.severity_counts[s] || 0;
    return n ? `<span class="sev" data-severity="${s}">${n} ${s}</span>` : "";
  }).join("");
}

function advisoryHtml(f) {
  const a = f.advisory;
  const links = (a.urls || []).map(u => safeHref(u)
    ? `<a href="${esc(safeHref(u))}" target="_blank" `
      + `rel="noopener noreferrer">${esc(u.split("/").pop())}</a>`
    : esc(String(u).split("/").pop())).join(", ");
  const linked = new Set((a.urls || []).map(u => u.split("/").pop()));
  const aliases = (a.ids || []).filter(i => !linked.has(i));
  const rated = (a.severity_sources || []).map(s => `${esc(s.advisory_id)}: `
    + `${esc(s.severity || "unrated")} <span class="muted">(${esc(s.source)}`
    + `${s.score != null ? " " + esc(s.score) : ""})</span>`).join(" · ");
  const where = (f.source_evidence || []).slice(0, 2).map(srcLink).join(", ");
  return `<li class="advisory" data-severity="${esc(f.severity)}">${sevTag(f.severity)} `
    + `<strong>${links}</strong>${aliases.length ? ` <span class="muted">also ${esc(aliases.join(", "))}</span>` : ""}`
    + `<p>${esc(f.description)}</p><dl class="adv-facts">`
    + `<dt>Installed</dt><dd><code>${esc(a.installed_version)}</code> (${esc(a.match)})</dd>`
    + `<dt>Affected</dt><dd>${esc((a.affected_ranges || []).join("; ") || "not stated by the advisory")}</dd>`
    + `<dt>Fixed in</dt><dd>${a.fixed_version ? `<code>${esc(a.fixed_version)}</code>`
      : "no fixed release recorded"}</dd>`
    + `<dt>Severity</dt><dd>${esc(a.severity_rule)}: ${rated}</dd>`
    + (a.modified ? `<dt>Updated</dt><dd>${esc(a.modified)}</dd>` : "")
    + (where ? `<dt>Declared at</dt><dd>${where}</dd>` : "")
    + `</dl></li>`;
}

function renderFindings(d) {
  const findings = d.findings || [];
  const byEntity = {};
  for (const f of findings) {
    if (f.advisory) (byEntity[f.entity_id] = byEntity[f.entity_id] || []).push(f);
  }
  const groups = d.vulnerable_packages || [];
  $("vulnPackages").innerHTML = groups.length
    ? `<h3 class="subhead">Vulnerable packages (${groups.length})</h3>` + groups.map(g => {
      const items = (byEntity[g.entity_id] || []).slice().sort((a, b) =>
        (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));
      const fixed = items.length - g.without_known_fix;
      const upgrade = g.recommended_version
        ? `Upgrade to <strong><code>${esc(g.recommended_version)}</code></strong>: `
          + `clears ${fixed === items.length ? "all " : ""}${fixed} of ${items.length} advisories `
          + `with a known fixed release. Check compatibility before upgrading.`
        : "No fixed release is recorded for these advisories; see each advisory.";
      const none = g.without_known_fix && g.recommended_version
        ? ` ${g.without_known_fix} advisory(ies) have no fixed release recorded.` : "";
      return `<article class="vuln-card" data-row="true" `
        + `data-severities="${esc([...new Set(items.map(i => i.severity))].join(" "))}">`
        + `<header>${sevTag(g.severity)} <strong>${esc(g.package)}</strong> `
        + `<code>${esc(g.installed_version || "")}</code> <span class="muted">`
        + `${items.length} advisor${items.length === 1 ? "y" : "ies"}</span></header>`
        + `<p class="upgrade">${upgrade}${esc(none)}</p>`
        + `<details><summary>Advisory details</summary><ul class="advisories">`
        + items.map(advisoryHtml).join("") + `</ul></details></article>`;
    }).join("")
    : "";
  const lookup = (d.stats && d.stats.vuln_lookup) || {};
  if (!groups.length && lookup.status && lookup.status !== "complete") {
    $("vulnPackages").innerHTML = `<p class="notice">Known-vulnerability lookup: `
      + `${esc(lookup.status.replace("_", " "))}. See Limits above.</p>`;
  }

  const code = findings.filter(f => !f.advisory);
  const fb = $("findings").querySelector("tbody");
  $("codeFindingsTitle").hidden = !groups.length;
  if (!code.length) {
    const scope = d.analysis_scope || {};
    const why = !scope.production_ai_components
      ? "No AI component was found in production code, so the AI rules had nothing to check."
      : `The ${scope.production_ai_components} AI component(s) in production code matched none `
        + "of the rules. That covers the applied rules, not every possible risk.";
    fb.innerHTML = `<tr><td colspan="4" class="empty">No code or configuration findings. `
      + `${esc(why)}</td></tr>`;
  } else {
    fb.innerHTML = code.slice().sort((a, b) =>
      (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)).map((f, index) => {
      const locs = (f.source_evidence || []).slice(0, 3).map(srcLink).join("<br>") || "—";
      return `<tr data-row="true" data-severity="${esc(f.severity)}">`
        + `<td>${sevTag(f.severity)}</td>`
        + `<td><details class="finding"${index ? "" : " open"}><summary>${icon("chevron")}`
        + `<span class="finding-title">${esc(f.title)}</span></summary>`
        + `${findingThreeParts(f)}</details></td>`
        + `<td>${locs}<br><span class="muted">${esc(f.entity_name || "—")}</span></td>`
        + `<td><code>${esc(f.rule_id)}</code></td></tr>`;
    }).join("");
  }
}

function renderDependencies(dep) {
  const body = $("deps").querySelector("tbody");
  if (!dep) {
    $("depsLead").textContent = "This backend did not return a dependency table.";
    body.innerHTML = "";
    return;
  }
  const s = dep.summary;
  // The graph is drawn when first shown; a new result starts it afresh.
  depsData = dep;
  $("depsGraph").innerHTML = "";
  const graphButton = document.querySelector('[data-deps-view="graph"]');
  graphButton.disabled = !s.edges;
  graphButton.title = s.edges ? "" : "No lockfile records package-to-package dependencies";
  setDepsView(s.edges ? "graph" : "table");
  const byId = Object.fromEntries(dep.packages.map((p, i) => [p.id, { ...p, index: i }]));
  $("depsLead").textContent = `${plural(s.total, "package")}: ${s.direct} direct, `
    + `${s.transitive} transitive, ${s.ai} AI.`;
  const notice = $("depsNotice");
  notice.hidden = !s.total || s.relations_resolved === s.total;
  notice.innerHTML = !s.relations_resolved
    ? `<strong>Dependency relations unresolved:</strong> ${s.total} package(s) detected, but no `
      + "lockfile that records package-to-package dependencies was found. Their own dependencies "
      + "are <em>unknown</em>, not absent, and transitive packages are missing from this list."
    : `Relations are known for ${s.relations_resolved} of ${s.total} package(s), from `
      + `${esc(s.graph_lockfiles.join(", "))}. The rest show “unknown”.`;
  const name = (id) => {
    const p = byId[id];
    return p ? `<button type="button" class="link dep-jump" data-dep="${p.index}">${esc(p.name)}</button>` : esc(id);
  };
  body.innerHTML = dep.packages.length ? dep.packages.map((p, i) => {
    const deps = p.relations === "unknown"
      ? `<span class="muted" title="No edge-recording lockfile covers this package">unknown</span>`
      : (p.depends_on.length ? p.depends_on.map(name).join(", ") : `<span class="muted">none (lockfile)</span>`);
    const req = p.required_by.length ? p.required_by.map(name).join(", ")
      : (p.scope === "direct" ? `<span class="muted">this project</span>` : `<span class="muted">—</span>`);
    const version = p.version
      ? `<code>${esc(p.version)}</code>${p.version_pinned ? "" : ` <span class="muted">declared range</span>`}`
      : `<span class="muted">unknown</span>`;
    const where = [...new Set(p.locations || [])].slice(0, 2).map(loc => {
      const [file, line] = loc.split(/:(?=\d)/);
      return srcLink({ file, line_start: Number(line) || 1, line_end: Number(line) || 1 });
    }).join("<br>");
    const findings = p.finding_count
      ? `<button type="button" class="link dep-findings" data-name="${esc(p.name)}">`
        + `${sevTag(p.severity)} ${p.finding_count}</button>` : `<span class="muted">0</span>`;
    const ctx = p.production ? "" : ` <span class="tag">${esc(p.source_contexts.join(", "))}</span>`;
    return `<tr id="dep-${i}" data-row="true" data-scope="${esc(p.scope)}" data-ai="${p.ai}" `
      + `data-findings="${p.finding_count ? "yes" : "no"}" data-relations="${esc(p.relations)}">`
      + `<td><strong>${esc(p.name)}</strong>${p.ai ? ' <span class="tag">AI</span>' : ""}${ctx}`
      + `<br><span class="muted">${esc(p.ecosystem || "")}${p.purl ? " · " + esc(p.purl) : ""}</span></td>`
      + `<td>${version}</td><td>${esc(p.scope)}</td><td>${deps}</td><td>${req}</td>`
      + `<td>${where || "—"}</td><td>${findings}</td></tr>`;
  }).join("") : `<tr><td colspan="7" class="empty">No dependency manifest or lockfile was found.</td></tr>`;
  body.querySelectorAll(".dep-jump").forEach(btn => btn.addEventListener("click", () => {
    $("depsFilter").value = "all"; $("depsSearch").value = ""; filterDeps();
    const row = $("dep-" + btn.dataset.dep);
    row.scrollIntoView({ block: "center" });
    row.classList.add("is-flash");
    setTimeout(() => row.classList.remove("is-flash"), 1600);
  }));
  body.querySelectorAll(".dep-findings").forEach(btn => btn.addEventListener("click", () => {
    showFindingsFor(btn.dataset.name);
  }));
}

function showFindingsFor(name) {
  $("findingSearch").value = name;
  $("severityFilter").value = "all";
  selectTab("findings");
  filterFindings();
}

function filterDeps() {
  const mode = $("depsFilter").value;
  filterRows("deps", "depsSearch", null, null, "No packages match the current filters.", (row) =>
    mode === "all" || (mode === "direct" && row.dataset.scope === "direct")
    || (mode === "transitive" && row.dataset.scope === "transitive")
    || (mode === "ai" && row.dataset.ai === "true")
    || (mode === "findings" && row.dataset.findings === "yes")
    || (mode === "unknown" && row.dataset.relations === "unknown"));
}

// What the map leaves out, in one line.
function renderGraphLead(d, shown, hidden) {
  const scope = d.analysis_scope || {};
  const total = ((d.inventory || {}).entities || []).length;
  const left = scope.excluded_non_production_entities;
  $("graphLead").textContent = `Production code only. ${shown} of ${plural(total, "component")} drawn`
    + (hidden ? `, ${plural(hidden, "supporting package")} hidden` : "")
    + (left ? `, ${left} in tests, examples or docs left out` : "") + ".";
}

function renderInventory(d) {
  const allEnts = (d.inventory && d.inventory.entities) || [];
  const ib = $("inventory").querySelector("tbody");
  const ents = allEnts.slice().sort((a, b) => {
    // What the AI system is made of first, its packages after that, AI packages on top.
    const place = (e) => (TYPE_ORDER.includes(e.type) ? TYPE_ORDER.indexOf(e.type) : TYPE_ORDER.length)
      + (e.type === "package" && !e.ai ? .5 : 0);
    return place(a) - place(b) || a.name.localeCompare(b.name);
  });
  $("invSummary").textContent = Object.entries(d.counts || {})
    .map(([k, v]) => plural(v, typeWord(k))).join(" · ");
  ib.innerHTML = ents.length ? ents.map(e => {
    const prov = e.provider || e.source || e.source_kind || e.ecosystem || "—";
    const loc = e.source_evidence && e.source_evidence[0] ? srcLink(e.source_evidence[0]) : "—";
    const contexts = (e.source_contexts || []).join(", ") || "—";
    const typeCell = `<span class="type-cell">${icon(iconOf(e.type), "dot-" + e.type)}`
      + `${esc(typeWord(e.type))}${e.type === "package" && e.ai ? ' <span class="tag">AI</span>' : ""}</span>`;
    const reach = e.type === "package" ? "n/a" : ((e.usage && e.usage.reachable) || "unknown");
    const version = e.version || e.revision;
    const scope = e.type === "package" && e.dependency_scope ? ` <span class="muted">${esc(e.dependency_scope)}</span>` : "";
    return `<tr data-row="true" data-type="${esc(e.type)}" data-reach="${esc(reach)}" `
      + `data-contexts="${esc((e.source_contexts || []).join(" "))}">`
      + `<td>${typeCell}</td><td><strong>${esc(e.name)}</strong></td>`
      + `<td>${version ? `<code>${esc(version)}</code>` : '<span class="muted">unknown</span>'}${scope}</td>`
      + `<td>${esc(prov)}</td><td>${usageCell(e, reach)}</td>`
      + `<td>${esc(contexts)}</td><td>${loc}</td></tr>`;
  }).join("") : `<tr><td colspan="7" class="empty">No components were discovered.</td></tr>`;

  const fill = (id, values, label) => {
    const select = $(id);
    select.innerHTML = `<option value="all">${label}</option>`;
    values.forEach(v => {
      const option = document.createElement("option");
      option.value = v;
      option.textContent = v.charAt(0).toUpperCase() + v.slice(1);
      select.appendChild(option);
    });
  };
  fill("typeFilter", [...new Set(ents.map(e => e.type))].sort(), "All types");
  fill("contextFilter", [...new Set(ents.flatMap(e => e.source_contexts || []))].sort(),
    "All contexts");
}

// The exports re-run the same request as the result on screen (same ref).
// An export of the result on screen. A scan returns a result_id the server
// keeps for a while, so the report and SARIF come from that same result with
// no second clone. If it has expired (404), or the backend predates result
// ids, fall back to asking for a fresh analysis.
async function exportFetch(kind) {
  if (lastRequest.demo) {
    return fetch(lastRequest.api + `/api/demo/${kind}`, exportRequest());
  }
  const id = lastResult && lastResult.result_id;
  if (id) {
    const resp = await fetch(`${lastRequest.api}/api/results/${encodeURIComponent(id)}/${kind}`);
    if (resp.status !== 404) return resp;
    setStatus("The kept result expired; analyzing the repository again for the export…", false);
  }
  return fetch(lastRequest.api + `/api/${kind}`, exportRequest());
}

function exportRequest() {
  return lastRequest.demo
    ? { method: "POST" }
    : { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repo_url: lastRequest.repo_url, ref: lastRequest.ref || null,
          resolve: lastRequest.resolve }) };
}

async function download() {
  if (!lastRequest) return;
  const button = $("download");
  const original = button.innerHTML;
  button.disabled = true;
  button.textContent = "Building report…";
  setStatus("Building the HTML report…", false);
  try {
    const resp = await exportFetch("report");
    if (!resp.ok) throw new Error("HTTP " + resp.status);
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = "aibom-report.html";
    document.body.appendChild(a); a.click(); a.remove();
    URL.revokeObjectURL(url);
    setStatus("Report downloaded.", false);
  } catch (e) {
    setStatus("Report failed: " + e.message, true);
  } finally {
    button.disabled = false;
    button.innerHTML = original;
  }
}

function downloadCycloneDX() {
  if (!lastResult || !lastResult.cyclonedx) return;
  saveJson(lastResult.cyclonedx, "aibom.cdx.json", "CycloneDX SBOM");
}

function saveJson(payload, filename, label) {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  setStatus(label + " downloaded.", false);
}

function downloadInventory() {
  if (!lastResult || !lastResult.inventory) return;
  saveJson(lastResult.inventory, "aibom-inventory.json", "Inventory JSON");
}

// SARIF is built server-side so the file matches `aibom scan --sarif` exactly.
async function downloadSarif() {
  if (!lastRequest) return;
  const button = $("downloadSarif");
  const original = button.innerHTML;
  button.disabled = true;
  button.textContent = "Building SARIF…";
  try {
    const resp = await exportFetch("sarif");
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.detail || ("HTTP " + resp.status));
    saveJson(data, "aibom-findings.sarif", "SARIF log");
  } catch (e) {
    setStatus("SARIF export failed: " + e.message, true);
  } finally {
    button.disabled = false;
    button.innerHTML = original;
  }
}

// POST to an NDJSON endpoint: {"stage": id} lines, then {"result": ...} or
// {"error": detail, "status": code}. Returns NO_STREAM when the backend has no
// such endpoint (404/405) so the caller can fall back to the plain request.
const NO_STREAM = Symbol("no-stream");
async function postStream(url, body, signal, progress) {
  let resp;
  try {
    resp = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body), signal });
  } catch (e) {
    if (e.name === "AbortError") throw e;
    throw new BackendUnavailable("cannot reach " + apiBase() + " (" + e.message + ")");
  }
  if (resp.status === 404 || resp.status === 405) return NO_STREAM;
  const type = resp.headers.get("content-type") || "";
  if (!resp.ok || !type.includes("ndjson") || !resp.body) {
    // A validation error (plain JSON) or a static host (HTML): same handling
    // as a plain request.
    const text = await resp.text();
    let data;
    try { data = text ? JSON.parse(text) : {}; } catch (_) {
      throw new BackendUnavailable("no analysis backend at " + apiBase() + " (HTTP "
        + resp.status + ", and the reply was not JSON)");
    }
    if (!resp.ok) throw new Error(errorDetail(data, resp.status));
    return data;
  }
  progress.streamed = true;
  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffered = "";
  for (;;) {
    const { value, done } = await reader.read();
    buffered += decoder.decode(value || new Uint8Array(), { stream: !done });
    let nl;
    while ((nl = buffered.indexOf("\n")) >= 0) {
      const line = buffered.slice(0, nl).trim();
      buffered = buffered.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.stage) progress.stage(msg.stage);
      else if (msg.error) throw new Error(errorDetail({ detail: msg.error }, msg.status || 500));
      else if (msg.result) return msg.result;
    }
    if (done) throw new Error("the backend closed the connection before sending a result");
  }
}

function errorDetail(data, status) {
  const detail = data && data.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail.length) return detail.map(d => d.msg || d).join("; ");
  return "HTTP " + status;
}

async function postJson(url, body, signal) {
  const options = body
    ? { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body), signal }
    : { method: "POST", signal };
  let resp;
  try {
    resp = await fetch(url, options);
  } catch (e) {
    if (e.name === "AbortError") throw e;
    // Network-level failure: wrong address, backend down, CORS, offline.
    throw new BackendUnavailable("cannot reach " + apiBase() + " (" + e.message + ")");
  }
  const text = await resp.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch (_) {
    // Not JSON. A static host (GitHub Pages, a CDN) answers every POST with
    // HTML, which is exactly the "nothing happens" case.
    throw new BackendUnavailable(
      "no analysis backend at " + apiBase() + " (HTTP " + resp.status
      + ", and the reply was not JSON)");
  }
  if (!resp.ok) {
    // 404/405 on an API path means this origin serves the page but not the API.
    if (resp.status === 404 || resp.status === 405) {
      throw new BackendUnavailable(
        "no analysis backend at " + apiBase() + " (HTTP " + resp.status + ")");
    }
    throw new Error(data.detail || ("HTTP " + resp.status));
  }
  return data;
}

// --- backend address -------------------------------------------------------

function renderApiLine() {
  const base = apiBase();
  const sameOrigin = base === location.origin;
  $("apiLine").textContent = sameOrigin
    ? "In use: this server. Another address is remembered in this browser only."
    : "In use: " + base + ". The repository URL and the results go to this address.";
  // Outside the disclosure too: the visitor should always see where a
  // repository URL is about to be sent when it is not this server.
  const note = $("backendNote");
  note.hidden = sameOrigin;
  note.textContent = sameOrigin ? "" : "Analyses are sent to " + base + ".";
}

// A shared link asked for another backend: show it, prefilled, and let the
// visitor decide. Returns true when the visitor still has to choose.
function offerLinkedApi() {
  if (!linkedApi || linkedApi === apiBase() || !isRepositoryUrl(linkedApi)) return false;
  $("advancedInfo").open = true;
  $("apiEndpoint").value = linkedApi;
  setStatus("This link asks to send analyses to " + linkedApi + ". Your repository URL "
    + "and the results would go to that server. Choose \u201cUse this backend\u201d only "
    + "if you trust it.", true);
  return true;
}

function showApiEndpointField(message) {
  $("advancedInfo").open = true;
  $("apiEndpoint").value = apiOverride || "";
  if (message) setStatus(message, true);
  $("advancedInfo").scrollIntoView({ block: "nearest" });
  $("apiEndpoint").focus();
}

function saveApiEndpoint() {
  const value = $("apiEndpoint").value.trim().replace(/\/$/, "");
  if (value && !isRepositoryUrl(value)) {
    $("apiEndpoint").setAttribute("aria-invalid", "true");
    setStatus("Enter the backend address, including https://.", true);
    return;
  }
  $("apiEndpoint").removeAttribute("aria-invalid");
  apiOverride = value;
  storeApiBase(value);
  renderApiLine();
  checkBackend({ announce: true });
}

// Ask the backend whether it is there *before* the user clicks anything, so a
// missing backend reads as a setup step rather than a failed analysis.
async function checkBackend(options) {
  const announce = options && options.announce;
  const base = apiBase();
  try {
    const resp = await fetch(base + "/api/health");
    const data = await resp.json();
    if (!resp.ok || data.status !== "ok") throw new Error("HTTP " + resp.status);
    scannerVersion = data.version || "";
    if (announce) setStatus("Backend reachable (aibom " + (data.version || "?") + ").", false);
    return true;
  } catch (_) {
    showApiEndpointField(
      "No analysis backend at " + base + ". This page is only the interface — "
      + "point it at a running backend to analyze anything.");
    return false;
  }
}

// ── graphs (dependency-free SVG, laid out in layers) ─────────────────────────
const SVGNS = "http://www.w3.org/2000/svg";
// A type is told by its icon and its word; only five types also have a color (app.css).
const TYPE_ICON = new Set(["model", "agent", "prompt", "mcp_server", "tool", "service", "package",
  "dataset", "license", "identity", "input", "operation"]);
const iconOf = (type) => (TYPE_ICON.has(type) ? type : "package");
const TYPE_LABEL = { model: "Model", agent: "Agent", prompt: "Prompt", mcp_server: "MCP server",
  tool: "Tool", service: "Provider", package: "Package", dataset: "Dataset", license: "License",
  identity: "Identity", input: "Untrusted input", operation: "Operation" };
const TYPE_ORDER = Object.keys(TYPE_LABEL);
// The arrow points from dependent to dependency. `word` is written on the line,
// `dash` tells the relations apart where there are too many lines for words.
const EDGE_STYLE = {
  depends_on:  { dash: "",        word: "",          label: "depends on (package / SDK)" },
  served_by:   { dash: "6 3",     word: "served by", label: "served by (provider)" },
  invokes:     { dash: "10 2",    word: "invokes",   label: "invokes (tool / server)" },
  flows_to:    { dash: "1 2",     word: "flows to",  label: "prompt flows to (data flow)" },
  uses_prompt: { dash: "2 3",     word: "uses",      label: "uses prompt" },
  uses_model:  { dash: "4 2",     word: "uses",      label: "uses model" },
  runs_as:     { dash: "8 3",     word: "runs as",   label: "runs as (declared identity)" },
  connects_to: { dash: "12 3 2 3", word: "connects",  label: "connects to (MCP server)" },
  delegates_to: { dash: "6 3 2 3", word: "hands over", label: "hands over to (agent)" },
  reaches:     { dash: "",        word: "reaches",   label: "reaches (untrusted input)" },
  runs:        { dash: "",        word: "runs",      label: "runs (operation of the tool)" },
};
const EDGE_FALLBACK = { dash: "4 2", word: "related", label: "related" };
function edgeStyle(type) { return EDGE_STYLE[type] || EDGE_FALLBACK; }
// Up to this many relations carry their word on the line.
const WORDS_UP_TO = 40;

// Where the line leaves one card and enters the next, and how it bends.
function edgeCurve(l) {
  if (l.s === l.t) {
    // An agent that hands over to itself: a loop above the card.
    const { x, y, h } = l.s, top = y - h / 2;
    return [[x - 24, top], [x - 40, top - 32], [x + 40, top - 32], [x + 24, top - 3]];
  }
  const shift = (l.lane || 0) * 10;
  const x1 = l.s.x + l.s.w / 2, x2 = l.t.x - l.t.w / 2 - 3;
  const y1 = l.s.y + shift, y2 = l.t.y + shift;
  const bend = Math.max(28, Math.abs(x2 - x1) / 2);
  // A line that skips a column would run behind the card in between.
  const skips = Math.abs((l.t.col || 0) - (l.s.col || 0)) > 1;
  const dip = skips && Math.abs(y2 - y1) < 20 ? l.s.h * .9 : 0;
  return [[x1, y1], [x1 + bend, y1 + dip], [x2 - bend, y2 + dip], [x2, y2]];
}
function curveAt([a, b, c, d], t) {
  const at = (i) => (1 - t) ** 3 * a[i] + 3 * (1 - t) ** 2 * t * b[i]
    + 3 * (1 - t) * t * t * c[i] + t ** 3 * d[i];
  return [at(0), at(1)];
}
function placeEdge(l) {
  const c = l.curve = edgeCurve(l);
  l.el.setAttribute("d", `M ${c[0]} C ${c[1]} ${c[2]} ${c[3]}`);
  const put = (el, t) => {
    const [x, y] = curveAt(c, t);
    el.setAttribute("x", x); el.setAttribute("y", y);
  };
  // Nearer to the target, so the marks of a -> b and b -> a do not meet.
  if (l.mark) put(l.mark, l.s === l.t ? .5 : .74 - .14 * (l.lane || 0));
  if (l.word) put(l.word, l.s === l.t ? .5 : .5);
}
// A change is told by a mark and a word; color only repeats it.
const CHANGE = {
  added: { mark: "+", word: "Added" },
  removed: { mark: "−", word: "Removed" },
  changed: { mark: "Δ", word: "Changed" },
  unconfirmed: { mark: "?", word: "Not confirmed" },
  unchanged: { mark: "", word: "Unchanged" },
};
const changeOf = (item) => CHANGE[item.change] || CHANGE.unconfirmed;
const changeClass = (item) => (item.change && item.change !== "unchanged"
  ? ` c-${CHANGE[item.change] ? item.change : "unconfirmed"}` : "");

function svgEl(name, attrs) {
  const el = document.createElementNS(SVGNS, name);
  for (const k in attrs) el.setAttribute(k, attrs[k]);
  return el;
}

// Where a graph is drawn. Only the scan's own map has paths and findings.
const MAIN_GRAPH = { host: "graph", legend: "edgeLegend", detail: "graphDetail", main: true };
const DRIFT_GRAPH = { host: "driftDepGraph", legend: "driftDepLegend", detail: "driftDepDetail" };
const COMPARE_GRAPH = { host: "compareDepGraph", legend: "compareDepLegend", detail: "compareDepDetail",
  title: "AI usage map, before and after" };
// Package -> package dependencies from the lockfile.
const DEPS_GRAPH = { host: "depsGraph", legend: "depsLegend", detail: "depsDetail",
  compact: true, title: "Dependency graph" };

// The links without those that close a cycle (a depth-first search with its own
// stack). Otherwise two agents that hand over to each other would push one
// another to the right, one column per node of the map.
function withoutCycles(nodes, links) {
  const out = new Map(nodes.map(n => [n.id, []]));
  links.forEach(l => out.get(l.s.id).push(l));
  const state = new Map(); // 1: on the current path, 2: done
  const closing = new Set();
  for (const first of nodes) {
    if (state.has(first.id)) continue;
    state.set(first.id, 1);
    const stack = [{ id: first.id, next: 0 }];
    while (stack.length) {
      const top = stack[stack.length - 1];
      const link = out.get(top.id)[top.next++];
      if (!link) { state.set(top.id, 2); stack.pop(); continue; }
      const seen = state.get(link.t.id);
      if (seen === 1) closing.add(link);
      else if (!seen) { state.set(link.t.id, 1); stack.push({ id: link.t.id, next: 0 }); }
    }
  }
  return links.filter(l => !closing.has(l));
}

// Columns by depth: each component sits to the right of the deepest one that
// uses it (longest path), so arrows run left to right. An attack path takes the
// top row. Components without a relation go into a block below.
function layerLayout(nodes, links, { pad = 24, gapX = 88, gapY = 16 } = {}) {
  const linked = new Set(links.flatMap(l => [l.s.id, l.t.id]));
  const joined = nodes.filter(n => linked.has(n.id));
  const loose = nodes.filter(n => !linked.has(n.id));
  const depth = {};
  joined.forEach(n => { depth[n.id] = 0; });
  const forward = withoutCycles(joined, links);
  // Relaxation; ends because no cycle is left, and is bounded by the node count.
  for (let round = 0; round < joined.length; round++) {
    let changed = false;
    for (const l of forward) {
      if (depth[l.t.id] < depth[l.s.id] + 1) { depth[l.t.id] = depth[l.s.id] + 1; changed = true; }
    }
    if (!changed) break;
  }
  const columns = [];
  joined.forEach(n => { n.col = depth[n.id]; (columns[n.col] = columns[n.col] || []).push(n); });
  const rowH = Math.max(0, ...nodes.map(n => n.h)) + gapY;
  const parents = {};
  links.forEach(l => { (parents[l.t.id] = parents[l.t.id] || []).push(l.s); });
  const rows = Math.max(0, ...columns.map(c => c.length));
  const top = pad + 16; // room for a loop above the first row
  let x = pad;
  columns.forEach((col, i) => {
    // Later columns by the mean height of what uses them, which removes most crossings.
    const key = (n) => {
      const ys = (parents[n.id] || []).filter(p => p.y != null && p.col < i);
      return ys.length ? ys.reduce((sum, p) => sum + p.y, 0) / ys.length : Infinity;
    };
    col.sort((a, b) => (b.risk ? 1 : 0) - (a.risk ? 1 : 0)
      || (i ? key(a) - key(b) || 0 : 0) || a.label.localeCompare(b.label));
    const wide = Math.max(...col.map(n => n.w));
    const first = col.some(n => n.risk) ? 0 : (rows - col.length) / 2;
    col.forEach((n, j) => { n.x = x + n.w / 2; n.y = top + (first + j) * rowH + n.h / 2; });
    x += wide + gapX;
  });
  let W = columns.length ? x - gapX + pad : pad * 2, H = top + rows * rowH - gapY + pad;
  if (loose.length) {
    loose.sort((a, b) => TYPE_ORDER.indexOf(a.type) - TYPE_ORDER.indexOf(b.type)
      || a.label.localeCompare(b.label));
    const wide = Math.max(...loose.map(n => n.w)) + gapY;
    const across = Math.max(Math.floor((W - 2 * pad) / wide), Math.ceil(Math.sqrt(loose.length)), 1);
    const from = rows ? H : pad;
    loose.forEach((n, i) => {
      n.col = i % across;
      n.x = pad + n.col * wide + n.w / 2;
      n.y = from + Math.floor(i / across) * rowH + n.h / 2;
    });
    W = Math.max(W, pad * 2 + Math.min(across, loose.length) * wide - gapY);
    H = from + Math.ceil(loose.length / across) * rowH - gapY + pad;
  }
  return { W, H };
}

// The dependency table as a graph: one node per package, one edge per
// lockfile-recorded dependency, each citing its lockfile line.
function dependencyGraph(dep) {
  const ids = new Set(dep.packages.map(p => p.id));
  return {
    nodes: dep.packages.map(p => ({
      id: p.id, label: p.name, type: "package", severity: p.severity, direct: p.scope === "direct",
      version: p.version, scope: p.scope, location: (p.locations || [])[0],
      source_contexts: p.source_contexts,
    })),
    edges: dep.packages.flatMap(p => p.depends_on.filter(t => ids.has(t)).map(t => ({
      source: p.id, target: t, type: "depends_on",
      evidence: p.edge_evidence[t] ? [p.edge_evidence[t]] : [],
    }))),
  };
}

let depsData = null;
function setDepsView(mode) {
  const graph = mode === "graph";
  document.querySelectorAll("[data-deps-view]").forEach(b =>
    b.setAttribute("aria-pressed", String(b.dataset.depsView === mode)));
  $("depsMap").hidden = !graph;
  $("depsTable").hidden = graph;
  $("depsToolbar").hidden = graph;
  if (graph) drawDepsGraph();
}

// Drawn when the Dependencies tab is first shown.
function drawDepsGraph() {
  if (!depsData || $("depsSection").hidden || $("depsGraph").querySelector("svg")) return;
  renderGraph(dependencyGraph(depsData), lastResult ? lastResult.findings : [], DEPS_GRAPH);
}

// The scan's map. Each attack path the analyzer returned is drawn in full: its
// untrusted input and the operation its tool runs are not inventory components,
// so they become nodes here, each with the file:line the analyzer recorded.
function usageMap(d, withPackages) {
  const graph = d.graph || { nodes: [], edges: [] };
  const entities = new Map(((d.inventory || {}).entities || []).map(e => [e.id, e]));
  const supporting = (n) => n.type === "package" && !n.severity && !(entities.get(n.id) || {}).ai;
  const core = graph.nodes.filter(n => !supporting(n));
  const all = withPackages || !core.length;
  const nodes = new Map((all ? graph.nodes : core).map(n => [n.id, { ...n }]));
  const edges = graph.edges.filter(e => nodes.has(e.source) && nodes.has(e.target))
    .map(e => ({ ...e }));
  const extra = (id, type, label, evidence, risk) => {
    if (!nodes.has(id)) nodes.set(id, { id, type, label, location: evLoc(evidence), risk });
    nodes.get(id).risk = nodes.get(id).risk || risk;
  };
  const link = (source, target, type, evidence, risk) => {
    const same = edges.find(e => e.source === source && e.target === target && e.type === type);
    if (same) same.risk = same.risk || risk;
    else edges.push({ source, target, type, evidence: evidence ? [evLoc(evidence)] : [], risk });
  };
  const cited = (path, kind) => (path.source_evidence || []).find(ev => ev.kind === kind);
  for (const path of graph.exposure_paths || []) {
    const from = cited(path, "source");
    if (!from || !nodes.has(path.prompt_id)) continue;
    extra("input:" + path.source_kind, "input", path.source_kind, from, Boolean(path.privileged));
    link("input:" + path.source_kind, path.prompt_id, "reaches", from, Boolean(path.privileged));
  }
  for (const path of graph.impact_paths || []) {
    const from = cited(path, "source");
    const prompt = nodes.get(path.prompt_id);
    if (!prompt) continue;
    prompt.risk = true;
    if (from) {
      extra("input:" + path.source_kind, "input", path.source_kind, from, true);
      link("input:" + path.source_kind, path.prompt_id, "reaches", from, true);
    }
    for (const item of path.capabilities || []) {
      // The tool this prompt is already linked to; never one guessed by name alone.
      const bound = edges.find(e => e.source === path.prompt_id && e.type === "invokes"
        && (nodes.get(e.target) || {}).type === "tool"
        && nodes.get(e.target).label.split("@")[0] === item.tool_name);
      const at = (item.source_evidence || []).slice(-1)[0];
      if (!bound || !at) continue;
      bound.risk = true;
      nodes.get(bound.target).risk = true;
      const id = `operation:${bound.target}:${item.operation}`;
      extra(id, "operation", item.operation, at, true);
      link(bound.target, id, "runs", at, true);
    }
  }
  return { graph: { ...graph, nodes: [...nodes.values()], edges },
    shown: (all ? graph.nodes : core).length, hidden: graph.nodes.length - (all ? graph.nodes : core).length,
    packages: graph.nodes.length - core.length };
}

function renderUsageMap() {
  const map = usageMap(lastResult, $("showPackages").checked);
  const can = map.packages > 0 && map.packages < (lastResult.graph || { nodes: [] }).nodes.length;
  $("packageSwitch").hidden = !can;
  $("packageSwitchLabel").textContent = `Supporting packages (${map.packages})`;
  renderGraph(map.graph, lastResult.findings || []);
  renderGraphLead(lastResult, map.shown, map.hidden);
}

const measure = document.createElement("canvas").getContext("2d");
function textWidth(text) {
  measure.font = '500 13px "Geist", system-ui, sans-serif';
  return measure.measureText(text).width;
}
function fitText(text, width) {
  if (textWidth(text) <= width) return text;
  let cut = text;
  while (cut.length > 1 && textWidth(cut + "…") > width) cut = cut.slice(0, -1);
  return cut + "…";
}

function renderGraph(graph, findings, view = MAIN_GRAPH) {
  const ctx = { detail: view.detail, findings: findings || [], exposure: graph.exposure_paths || [],
    templates: graph.source_url_templates, host: view.host };
  if (view.main) {
    renderImpactPaths(graph.impact_paths || []);
    renderExposurePaths(ctx.exposure);
  }
  const host = $(view.host);
  const frame = host.closest(".graph-frame");
  const tools = graphToolbar(host);
  host.innerHTML = "";
  host._nodes = host._links = null;
  host._held = false;
  frame.classList.toggle("is-empty", !graph.nodes.length);
  frame.querySelector(".graph-bar").hidden = !graph.nodes.length;
  tools.querySelector(".graph-search").value = "";
  if (view.main) renderNodeLegend(graph.nodes, graph.edges.some(e => e.risk));
  detailReset(ctx);
  if (!graph.nodes.length) {
    // An empty map gets a reason and a next step, not a legend and "select a node".
    host.innerHTML = `<div class="empty-graph"><strong>Nothing to map.</strong> No AI component `
      + "was found in production code. Every package is listed under "
      + `<button type="button" class="link" data-goto="deps">Dependencies</button>.</div>`;
    renderEdgeLegend([], view.legend);
    return;
  }

  const nodes = graph.nodes.map(n => {
    const room = view.compact ? 150 : 176;
    const node = { ...n, text: fitText(n.label, room), h: view.compact ? 30 : 46 };
    node.caption = view.compact ? "" : TYPE_LABEL[n.type] || n.type;
    node.w = Math.ceil(Math.max(textWidth(node.text), node.caption.length * 6)) + 44;
    return node;
  });
  const byId = new Map(nodes.map(n => [n.id, n]));
  const lanes = {};
  const links = graph.edges.map(e => ({ s: byId.get(e.source), t: byId.get(e.target), type: e.type,
    evidence: e.evidence || [], change: e.change, risk: e.risk, edge: e })).filter(l => l.s && l.t);
  links.forEach(l => {
    const pair = l.s.id + "\n" + l.t.id;
    l.lane = lanes[pair] = (lanes[pair] ?? -1) + 1;
  });
  const adj = {}; nodes.forEach(n => adj[n.id] = new Set());
  links.forEach(l => { adj[l.s.id].add(l.t.id); adj[l.t.id].add(l.s.id); });
  const { W, H } = layerLayout(nodes, links, view.compact ? { gapX: 56, gapY: 10 } : {});

  const svg = svgEl("svg", { role: "group", "aria-label": view.title || "AI usage map" });
  const defs = svgEl("defs", {});
  for (const risk of [false, true]) {
    const marker = svgEl("marker", { id: `arrow-${view.host}${risk ? "-risk" : ""}`,
      viewBox: "0 0 8 8", refX: "6", refY: "4", markerWidth: "8", markerHeight: "8",
      markerUnits: "userSpaceOnUse", orient: "auto-start-reverse" });
    marker.appendChild(svgEl("path", { d: "M 0 0.5 L 7 4 L 0 7.5 z", class: "arrow" + (risk ? " is-risk" : "") }));
    defs.appendChild(marker);
  }
  const dots = svgEl("pattern", { id: `dots-${view.host}`, width: 20, height: 20,
    patternUnits: "userSpaceOnUse" });
  dots.appendChild(svgEl("circle", { cx: 1, cy: 1, r: 1, class: "graph-dot" }));
  defs.appendChild(dots);
  const scene = svgEl("g", {});
  const gEdges = svgEl("g", {}), gNodes = svgEl("g", {}), gMarks = svgEl("g", {});
  scene.append(gEdges, gMarks, gNodes);
  svg.append(defs, svgEl("rect", { width: "100%", height: "100%", fill: `url(#dots-${view.host})` }), scene);

  const worded = links.filter(l => edgeStyle(l.type).word).length <= WORDS_UP_TO;
  // The path in red is drawn last, above the other lines.
  links.slice().sort((a, b) => (a.risk ? 1 : 0) - (b.risk ? 1 : 0)).forEach(l => {
    const style = edgeStyle(l.type);
    const ln = svgEl("path", { class: "edge" + (l.risk ? " is-risk" : "") + changeClass(l),
      "data-type": l.type, "marker-end": `url(#arrow-${view.host}${l.risk ? "-risk" : ""})` });
    if (style.dash && !(worded && style.word)) ln.setAttribute("stroke-dasharray", style.dash);
    if (l.change === "removed") ln.setAttribute("stroke-dasharray", "5 3");
    if (l.change === "unconfirmed") ln.setAttribute("stroke-dasharray", "1.5 3");
    const title = svgEl("title", {});
    title.textContent = `${l.s.label} ${style.label} ${l.t.label}`
      + (l.change ? `: ${changeOf(l).word}` : "")
      + (l.evidence.length ? ` (${l.evidence[0]})` : "");
    ln.appendChild(title);
    gEdges.appendChild(ln); l.el = ln;
    if (worded && style.word) {
      l.word = svgEl("text", { class: "edge-word" + (l.risk ? " is-risk" : ""), "aria-hidden": "true" });
      l.word.textContent = style.word;
      gMarks.appendChild(l.word);
    }
    if (changeClass(l)) {
      l.mark = svgEl("text", { class: "change-mark edge-mark", "aria-hidden": "true" });
      l.mark.textContent = changeOf(l).mark;
      gMarks.appendChild(l.mark);
    }
    placeEdge(l);
  });
  renderEdgeLegend([...new Set(links.map(l => l.type))]
    .filter(type => !(worded && edgeStyle(type).word)), view.legend);

  nodes.forEach(n => {
    const g = svgEl("g", { class: "node" + (n.risk ? " is-risk" : "") + changeClass(n),
      "data-type": n.type, role: "button", tabindex: "0",
      "aria-label": `${n.label}, ${n.type}${n.risk ? ", on an attack path" : ""}`
        + `${n.change ? `, ${changeOf(n).word}` : ""}${n.severity ? `, ${n.severity} severity` : ""}` });
    const full = svgEl("title", {});
    full.textContent = `${n.label} (${n.type})${n.change ? `: ${changeOf(n).word}` : ""}`;
    g.append(full, svgEl("rect", { class: "card", width: n.w, height: n.h, rx: 8 }));
    const mark = svgEl("svg", { class: "icon", x: 12, y: n.h / 2 - 8, width: 16, height: 16, viewBox: "0 0 24 24" });
    mark.appendChild(svgEl("use", { href: "#i-" + iconOf(n.type) }));
    const text = svgEl("text", { x: 36, y: n.caption ? 20 : n.h / 2 + 4.5 });
    text.textContent = n.text;
    g.append(mark, text);
    if (n.caption) {
      const sub = svgEl("text", { class: "sub", x: 36, y: 35 });
      sub.textContent = n.caption;
      g.appendChild(sub);
    }
    if (n.severity) {
      const serious = n.severity === "critical" || n.severity === "high";
      g.appendChild(svgEl("circle", { class: "sev-dot", cx: n.w - 1, cy: 1, r: 5,
        fill: serious ? "var(--crit)" : n.severity === "medium" ? "var(--warn)" : "var(--muted)" }));
    }
    if (changeClass(n)) {
      g.appendChild(svgEl("circle", { class: "change-dot", cx: 0, cy: 0, r: 9 }));
      const sign = svgEl("text", { class: "change-mark", x: 0, y: 0, "aria-hidden": "true" });
      sign.textContent = changeOf(n).mark;
      g.appendChild(sign);
    }
    gNodes.appendChild(g);
    n.g = g;
    placeNode(n);
    const choose = () => selectNode(n, nodes, links, adj, ctx);
    g.addEventListener("click", (ev) => { ev.stopPropagation(); choose(); });
    g.addEventListener("keydown", (ev) => {
      if (ev.key !== "Enter" && ev.key !== " ") return;
      ev.preventDefault();
      ev.stopPropagation();
      choose();
    });
    g.addEventListener("focus", () => reveal(host, n));
    enableDrag(g, n, host, links);
  });
  if (!links.length && nodes.length > 1) {
    const note = document.createElement("p");
    note.className = "notice";
    note.textContent = `No relationship between these ${nodes.length} components could be `
      + "proven from the scanned lines. That is not a statement that they are unrelated.";
    host.appendChild(note);
  }

  enablePan(svg, host, () => clearSelection(host, ctx));
  // No taller than the drawing needs; full screen takes what there is (app.css).
  host.style.setProperty("--map-height",
    Math.round(Math.min(560, Math.max(300, H * Math.max(READABLE, Math.min(1, host.clientWidth / W)) + 64))) + "px");
  host.appendChild(svg);
  Object.assign(host, { _nodes: nodes, _links: links, _W: W, _H: H, _scene: scene, _dots: dots,
    _ctx: ctx, _select: (n) => selectNode(n, nodes, links, adj, ctx) });
  setZoom(host, "default");
  sizeWatch.observe(host);
}

function placeNode(n) {
  n.g.setAttribute("transform", `translate(${n.x - n.w / 2} ${n.y - n.h / 2})`);
}

// ── looking around in a graph ────────────────────────────────────────────────
// Below this scale the small type line in a card is under 9 px.
const READABLE = .84;
function applyView(host) {
  const { k, x, y } = host._view;
  const at = `translate(${x} ${y}) scale(${k})`;
  host._scene.setAttribute("transform", at);
  host._dots.setAttribute("patternTransform", at);
}
function setZoom(host, mode, at) {
  const w = host.clientWidth, h = host.clientHeight;
  if (!host._scene || !w || !h) return;
  const fit = Math.min(w / host._W, h / host._H);
  const old = host._view;
  if (mode === "default" || mode === "fit" || !old) {
    // The first view is readable even when it cannot show everything; "Fit" shows it all.
    const k = mode === "fit" ? Math.min(1.2, fit) : Math.min(1.2, Math.max(READABLE, fit));
    const risky = host._nodes.some(n => n.risk);
    const wide = host._W * k, high = host._H * k;
    host._view = { k, x: wide <= w ? (w - wide) / 2 : 0,
      y: high <= h ? (h - high) / 2 : risky ? 0 : (h - high) / 2 };
  } else {
    const k = Math.min(3, Math.max(Math.min(.2, fit), old.k * (mode === "in" ? 1.25 : .8)));
    const [cx, cy] = at || [w / 2, h / 2];
    host._view = { k, x: cx - (cx - old.x) * k / old.k, y: cy - (cy - old.y) * k / old.k };
    host._held = true;
  }
  applyView(host);
}
// A graph drawn while hidden, or whose frame changes size, is placed again
// until the reader has moved it or chosen a component.
const sizeWatch = new ResizeObserver((entries) => entries.forEach(({ target }) => {
  if (!target._held) setZoom(target, "default");
}));
// Bring a component into the frame (keyboard focus, or a link that selects it).
function reveal(host, n) {
  host.scrollTop = host.scrollLeft = 0;
  const view = host._view;
  if (!view) return;
  const edge = 16;
  const shift = (center, size, pan, room) => {
    const from = (center - size / 2) * view.k + pan, to = (center + size / 2) * view.k + pan;
    return from < edge ? edge - from : to > room - edge ? room - edge - to : 0;
  };
  const dx = shift(n.x, n.w, view.x, host.clientWidth), dy = shift(n.y, n.h, view.y, host.clientHeight);
  if (!dx && !dy) return;
  view.x += dx; view.y += dy;
  host._held = true;
  applyView(host);
}
function enablePan(svg, host, onClick) {
  let from = null, moved = false;
  svg.addEventListener("pointerdown", (ev) => {
    if (ev.button || ev.target.closest(".node")) return;
    from = { x: ev.clientX - host._view.x, y: ev.clientY - host._view.y, at: [ev.clientX, ev.clientY] };
    moved = false;
  });
  svg.addEventListener("pointermove", (ev) => {
    if (!from) return;
    if (!moved && Math.hypot(ev.clientX - from.at[0], ev.clientY - from.at[1]) < 4) return;
    if (!moved) { moved = true; svg.setPointerCapture(ev.pointerId); svg.classList.add("is-panning"); }
    host._view.x = ev.clientX - from.x;
    host._view.y = ev.clientY - from.y;
    host._held = true;
    applyView(host);
  });
  const stop = () => { from = null; svg.classList.remove("is-panning"); };
  svg.addEventListener("pointerup", stop);
  svg.addEventListener("pointercancel", stop);
  svg.addEventListener("click", () => { if (!moved) onClick(); moved = false; });
  // The page keeps its own scroll: the wheel zooms with Ctrl (or a pinch), and in full screen.
  svg.addEventListener("wheel", (ev) => {
    if (!ev.ctrlKey && !ev.metaKey && !document.fullscreenElement) return;
    ev.preventDefault();
    const box = host.getBoundingClientRect();
    setZoom(host, ev.deltaY < 0 ? "in" : "out", [ev.clientX - box.left, ev.clientY - box.top]);
  }, { passive: false });
}
function enableDrag(g, n, host, links) {
  let from = null, moved = false;
  g.addEventListener("pointerdown", (ev) => {
    from = { x: ev.clientX, y: ev.clientY, nx: n.x, ny: n.y };
    moved = false;
  });
  g.addEventListener("pointermove", (ev) => {
    if (!from) return;
    const dx = ev.clientX - from.x, dy = ev.clientY - from.y;
    if (!moved && Math.hypot(dx, dy) < 4) return;
    if (!moved) { moved = true; g.setPointerCapture(ev.pointerId); }
    n.x = from.nx + dx / host._view.k;
    n.y = from.ny + dy / host._view.k;
    host._held = true;
    placeNode(n);
    links.forEach(l => { if (l.s === n || l.t === n) placeEdge(l); });
  });
  const stop = () => { from = null; };
  g.addEventListener("pointerup", stop);
  g.addEventListener("pointercancel", stop);
}

function graphToolbar(host) {
  const frame = host.closest(".graph-frame");
  const tools = frame.querySelector(".graph-tools");
  if (tools.dataset.ready) return tools;
  tools.dataset.ready = "1";
  const button = (action, name, label) => `<button type="button" class="ghost icon-button" `
    + `data-zoom="${action}" aria-label="${label}" title="${label}">${icon(name)}</button>`;
  tools.innerHTML = `<input type="search" class="graph-search" placeholder="Find a component" `
    + `aria-label="Find a component in the map">`
    + button("out", "minus", "Zoom out") + button("in", "plus", "Zoom in")
    + button("fit", "fit", "Fit to frame") + button("full", "maximize", "Full screen");
  tools.querySelectorAll("[data-zoom]").forEach(b => b.addEventListener("click", () => {
    if (b.dataset.zoom !== "full") return setZoom(host, b.dataset.zoom);
    return document.fullscreenElement ? document.exitFullscreen() : frame.requestFullscreen();
  }));
  if (!document.fullscreenEnabled) tools.querySelector('[data-zoom="full"]').hidden = true;
  frame.addEventListener("fullscreenchange", () => { host._held = false; });
  const search = tools.querySelector(".graph-search");
  const find = (select) => {
    const q = search.value.trim().toLocaleLowerCase();
    const nodes = host._nodes || [];
    const hits = nodes.filter(n => q && n.label.toLocaleLowerCase().includes(q));
    nodes.forEach(n => n.g.classList.toggle("is-hit", hits.includes(n)));
    if (hits.length) reveal(host, hits[0]);
    if (select && hits.length) host._select(hits[0]);
  };
  search.addEventListener("input", () => find(false));
  search.addEventListener("keydown", (e) => { if (e.key === "Enter") find(true); });
  return tools;
}

function renderNodeLegend(nodes, risky) {
  const types = TYPE_ORDER.filter(type => type !== "input" && type !== "operation"
    && nodes.some(n => n.type === type));
  $("nodeLegend").hidden = !nodes.length;
  $("nodeLegend").innerHTML = types.map(type =>
    `<span>${icon(iconOf(type), "dot-" + type)}${esc(TYPE_LABEL[type])}</span>`).join("")
    + (risky ? `<span>${icon("arrow", "dot-risk")}Attack path</span>` : "");
}

function renderEdgeLegend(types, legendId = "edgeLegend") {
  const host = $(legendId);
  host.hidden = !types.length;
  host.innerHTML = types.map(type => {
    const style = edgeStyle(type);
    return `<span><svg width="26" height="8" aria-hidden="true"><line class="edge" x1="1" y1="4" x2="25" y2="4"`
      + `${style.dash ? ` stroke-dasharray="${style.dash}"` : ""}/></svg>${esc(style.label)}</span>`;
  }).join("");
}

function renderImpactPaths(paths) {
  const host = $("impactPaths");
  host.hidden = !paths.length;
  host.innerHTML = paths.map(path => {
    const models = (path.model_names || []).join(", ") || "unresolved model";
    const tools = (path.tool_names || []).join(", ") || "unresolved tool";
    const consequences = [...new Set((path.capabilities || []).map(item => item.impact))].join("; ");
    const route = `${path.source_kind} \u2192 ${path.route_label || "privileged instructions"} \u2192 ${models} \u2192 ${tools}`;
    const where = [...new Map((path.source_evidence || []).map(ev => [evLoc(ev), ev])).values()]
      .slice(0, 4).map(srcLink).join(" ");
    const operations = (path.capabilities || []).map(item =>
      `${item.operation}(${(item.controlled_parameters || []).join(", ")})`).join(", ");
    return `<article class="impact-path"><header>${sevTag(path.severity)}`
      + `${path.evidence_level ? evidenceTag(path.evidence_level) : ""}`
      + `<span class="impact-route">${esc(route)}</span></header>`
      + `<p class="caption">Could ${esc(consequences)}. ${where}</p>`
      + `<p class="caption">Input controls <code>${esc(operations)}</code> \u00b7 confidence `
      + `${Number(path.confidence || 0).toFixed(2)}</p></article>`;
  }).join("");
}

function renderExposurePaths(paths) {
  $("exposureInfo").hidden = !paths.length;
  $("exposureTitle").textContent = `Input that reaches a prompt (${paths.length})`;
  $("exposurePaths").innerHTML = paths.map(path => {
    const models = (path.model_names || []).join(", ") || "unresolved model";
    const label = `${path.source_kind} \u2192 ${path.sink_kind} \u2192 ${models}`;
    const prefix = path.privileged ? "Privileged prompt" : "Expected user input";
    const where = (path.source_evidence || []).slice(0, 2).map(srcLink).join(" ");
    return `<div class="exposure-path" data-privileged="${path.privileged ? "true" : "false"}">`
      + `<strong>${esc(prefix)}</strong><code>${esc(label)}</code>`
      + `<span class="caption">${esc(trustBoundaryLabel(path.trust_boundary))} ${where}</span></div>`;
  }).join("");
}

function selectNode(node, nodes, links, adj, ctx) {
  const keep = adj[node.id];
  nodes.forEach(n => {
    n.g.classList.toggle("is-dim", n.id !== node.id && !keep.has(n.id));
    n.g.classList.toggle("is-selected", n.id === node.id);
  });
  links.forEach(l => {
    const dim = l.s.id !== node.id && l.t.id !== node.id;
    for (const el of [l.el, l.mark, l.word]) if (el) el.classList.toggle("is-dim", dim);
  });
  detailShow(node, links, ctx);
  const host = $(ctx.host);
  host._held = true;
  reveal(host, node); // the detail panel may now cover where it was
}

function clearSelection(host, ctx) {
  (host._nodes || []).forEach(n => n.g.classList.remove("is-dim", "is-selected"));
  (host._links || []).forEach(l => {
    for (const el of [l.el, l.mark, l.word]) if (el) el.classList.remove("is-dim");
  });
  detailReset(ctx);
}

function openDetail(ctx, html) {
  const panel = $(ctx.detail);
  panel.innerHTML = `<button type="button" class="ghost icon-button detail-close" `
    + `aria-label="Close details">${icon("close")}</button>` + html;
  panel.hidden = false;
  panel.scrollTop = 0;
  panel.closest(".graphgrid").classList.add("has-detail");
  panel.querySelector(".detail-close").addEventListener("click", () => {
    const chosen = ($(ctx.host)._nodes || []).find(n => n.g.classList.contains("is-selected"));
    clearSelection($(ctx.host), ctx);
    if (chosen) chosen.g.focus({ preventScroll: true });
  });
}

function detailReset(ctx) {
  const panel = $(ctx.detail);
  panel.innerHTML = "";
  panel.hidden = true;
  panel.closest(".graphgrid").classList.remove("has-detail");
}

// ── one map for two revisions ────────────────────────────────────────────────
let changeGraph = null;
const typeWord = (type) => (type === "mcp_server" ? "MCP server" : type);
const changeWord = (item) => `<span class="change-word">${changeOf(item).mark} ${changeOf(item).word}</span>`;

// Every cited place of one revision, opened at that revision when it is on a forge.
function placesHtml(evidence, total, template) {
  const places = (evidence || []).map(ev => {
    const text = ev.file + (ev.line ? ":" + ev.line : ev.pointer ? "#" + ev.pointer : "");
    return forgeLink({ file: ev.file, line_start: ev.line }, text, template);
  });
  const rest = (total || places.length) - places.length;
  return places.join("<br>") + (rest > 0 ? `<br><span class="muted">and ${rest} more</span>` : "");
}
// Both revisions' places; one line when they cite the same ones.
function sidesHtml(item, templates) {
  const html = (side, name) => item[side]
    ? placesHtml(item[side].evidence, item[side].evidence_total, (templates || {})[name]) : "";
  const before = html("before", "baseline"), after = html("after", "candidate");
  // "Not there" only when that revision could have shown it.
  const absent = item.change === "unconfirmed" ? "not known" : "not there";
  return `<dl class="adv-facts"><dt>Baseline</dt><dd>${before || absent}</dd>`
    + `<dt>Candidate</dt><dd>${after || absent}</dd></dl>`;
}
function itemChangesHtml(item, templates) {
  const side = (values) => (values || []).length
    ? values.map(v => `<code>${esc(v)}</code>`).join(", ") : "—";
  return (item.changes || []).map(c => `<li><strong>${esc(c.title)}</strong>`
    + `${c.tool ? ` <code>${esc(c.tool)}</code>` : ""}`
    + `${c.confirmed ? "" : ` <span class="evidence-tag">review required</span>`}`
    + ((c.before || []).length || (c.after || []).length
      ? `<br>${side(c.before)} → ${side(c.after)}` : "")
    + [["before_evidence", "baseline"], ["after_evidence", "candidate"]]
      .filter(([key]) => (c[key] || []).length)
      .map(([key, name]) => `<br><span class="muted">${name}:</span> `
        + placesHtml(c[key], 0, (templates || {})[name])).join("")
    + "</li>").join("");
}

function changeDetail(node, links, ctx) {
  const changes = itemChangesHtml(node, ctx.templates);
  let html = `<span class="dt-type">${esc(typeWord(node.type))}</span>`
    + `<h3 class="dt-name">${esc(node.label)}</h3><p>${changeWord(node)}</p>`;
  if (node.reason) html += `<p class="muted">Not confirmed: ${esc(node.reason)}.</p>`;
  if (node.provider && node.type !== "prompt") html += `<div class="muted">Provider: ${esc(node.provider)}</div>`;
  for (const note of node.notes || []) html += `<div class="muted">Not known: ${esc(note)}.</div>`;
  if (changes) html += `<div class="dt-find"><strong>What changed</strong><ul class="dt-links">${changes}</ul></div>`;
  html += `<div class="dt-find"><strong>Evidence</strong>${sidesHtml(node, ctx.templates)}</div>`;
  const near = [...links.filter(l => l.s.id === node.id).map(l => ({ l, other: l.t, out: true })),
    ...links.filter(l => l.t.id === node.id && l.s !== l.t).map(l => ({ l, other: l.s, out: false }))];
  html += `<div class="dt-find"><strong>Connections</strong>`;
  html += near.length ? `<ul class="dt-links">` + near.map(({ l, other, out }, index) => {
    const verb = esc(edgeStyle(l.type).label);
    const name = `<button type="button" class="link" data-near="${index}">${esc(other.label)}</button>`
      + ` <span class="muted">(${esc(typeWord(other.type))})</span>`;
    return `<li>${out ? `${verb} ${name}` : `${name} ${verb} this`} ${changeWord(l)}`
      + (l.edge.reason ? `<div class="muted">${esc(l.edge.reason)}</div>` : "")
      + (l.edge.changes.length ? `<ul>${itemChangesHtml(l.edge, ctx.templates)}</ul>` : "")
      + `${sidesHtml(l.edge, ctx.templates)}</li>`;
  }).join("") + "</ul>" : `<p class="muted">No proven connection in what the map shows.</p>`;
  html += "</div>";
  openDetail(ctx, html);
  $(ctx.detail).querySelectorAll("[data-near]").forEach(button => button.addEventListener("click", () => {
    const target = near[Number(button.dataset.near)].other;
    $(ctx.host)._select(target);
    target.g.focus();
  }));
}

const CHANGE_STATUS = {
  changed: "The map changed between the two revisions.",
  review_required: "No confirmed change, but something could not be compared.",
  no_change: "Nothing in the map changed.",
  no_change_found: "No change was found in what could be read.",
};
const CHANGE_ROWS = 200;

function renderChangeGraph(graph, fallback) {
  changeGraph = graph || null;
  $("compareDepStages").hidden = !graph;
  $("compareDepChanges").innerHTML = "";
  if (!graph) {
    // An older backend has only the candidate's map.
    $("compareDepTitle").textContent = "AI usage map, candidate";
    $("compareDepStatus").textContent = "";
    $("compareChangeLegend").hidden = true;
    renderGraph(fallback || { nodes: [], edges: [] }, [], COMPARE_GRAPH);
    return;
  }
  $("compareDepTitle").textContent = "AI usage map, before and after";
  const count = (counts) => ["added", "removed", "changed", "unconfirmed"]
    .filter(kind => counts[kind]).map(kind => `${counts[kind]} ${CHANGE[kind].word.toLowerCase()}`)
    .join(", ") || "no change";
  const missed = [["baseline", "Baseline"], ["candidate", "Candidate"]]
    .filter(([side]) => ((graph.incomplete || {})[side] || []).length)
    .map(([side, name]) => ` ${name}, not read: ${graph.incomplete[side].join("; ")}.`).join("");
  $("compareDepStatus").textContent = `${CHANGE_STATUS[graph.status] || ""} Components: `
    + `${count(graph.node_counts)}. Relations: ${count(graph.edge_counts)}.${missed}`;
  setChangeStage("both");
  renderChangeRows(graph);
}

function setChangeStage(stage) {
  if (!changeGraph) return;
  document.querySelectorAll("[data-change-stage]").forEach(b =>
    b.setAttribute("aria-pressed", String(b.dataset.changeStage === stage)));
  let { nodes, edges } = changeGraph;
  if (stage === "changes") {
    edges = edges.filter(e => e.change !== "unchanged");
    const ends = new Set(edges.flatMap(e => [e.source, e.target]));
    nodes = nodes.filter(n => n.change !== "unchanged" || ends.has(n.id));
  } else if (stage !== "both") {
    nodes = nodes.filter(n => n[stage]);
    edges = edges.filter(e => e[stage]);
  }
  const cited = (e) => ((e.after || e.before || {}).evidence || [])
    .map(ev => ev.file + (ev.line ? ":" + ev.line : ev.pointer ? "#" + ev.pointer : ""));
  $("compareChangeLegend").hidden = !nodes.length;
  $("compareChangeLegend").innerHTML = ["added", "removed", "changed", "unconfirmed"]
    .map(kind => `<span>${changeWord({ change: kind })}</span>`).join("");
  renderGraph({ nodes, edges: edges.map(e => ({ ...e, evidence: cited(e) })),
    source_url_templates: changeGraph.source_url_templates }, [], COMPARE_GRAPH);
  if (stage === "changes" && !nodes.length) {
    $("compareDepGraph").innerHTML = `<div class="empty-graph">Nothing changed in the map.</div>`;
  }
}

// The same changes as text, for a reader who does not use the drawing.
function renderChangeRows(graph) {
  const names = new Map(graph.nodes.map(n => [n.id, n.label]));
  const rows = [
    ...graph.nodes.map(n => ({ item: n, select: n.id,
      what: `<button type="button" class="link" data-select="${esc(n.id)}">${esc(n.label)}</button>`
        + ` <span class="muted">(${esc(typeWord(n.type))})</span>` })),
    ...graph.edges.map(e => ({ item: e,
      what: `<button type="button" class="link" data-select="${esc(e.source)}">${esc(names.get(e.source))}</button>`
        + ` ${esc(edgeStyle(e.type).label)} `
        + `<button type="button" class="link" data-select="${esc(e.target)}">${esc(names.get(e.target))}</button>` })),
  ].filter(row => row.item.change !== "unchanged");
  if (!rows.length) return;
  const places = graph.source_url_templates;
  const host = $("compareDepChanges");
  host.innerHTML = `<div class="tablewrap"><table id="graphChanges"><thead><tr><th>Change</th>`
    + `<th>Component or relation</th><th>Evidence</th></tr></thead><tbody>`
    + rows.slice(0, CHANGE_ROWS).map(({ item, what }) => `<tr><td>${changeWord(item)}</td><td>${what}`
      + (item.reason ? `<div class="muted">${esc(item.reason)}</div>` : "")
      + (item.changes.length ? `<ul class="dt-links">${itemChangesHtml(item, places)}</ul>` : "")
      + `</td><td>${sidesHtml(item, places)}</td></tr>`).join("") + "</tbody></table></div>"
    + (rows.length > CHANGE_ROWS
      ? `<p class="caption">The first ${CHANGE_ROWS} of ${rows.length} changes; the map has all.</p>` : "");
  host.querySelectorAll("[data-select]").forEach(button => button.addEventListener("click", () => {
    setChangeStage("both");
    const target = ($("compareDepGraph")._nodes || []).find(n => n.id === button.dataset.select);
    if (!target) return;
    $("compareDepGraph")._select(target);
    target.g.focus();
  }));
}

// "What uses it?": the server walks the usage map backwards (GET .../affected).
const USE_WORD = { names: "names", flows_to: "flows to", imports: "imports", trained_on: "was trained on",
  fine_tuned_from: "was made from" };
const useWord = (type) => USE_WORD[type] || edgeStyle(type).label.replace(/ \(.*\)$/, "");
const START_WORD = { model: "Models", mcp: "MCP servers", sdk: "SDKs", dataset: "Datasets" };
let affectedStarts = [];
let affectedRun = 0;

function renderAffectedForm(starts) {
  affectedRun++; // an answer about the previous scan must not land here
  affectedStarts = [...new Map(starts.map(s => [s.ref, s])).values()];
  $("affectedSection").hidden = !starts.length;
  $("affectedStatus").textContent = "";
  $("affectedResult").innerHTML = "";
  $("affectedStart").innerHTML = Object.keys(START_WORD).map(kind => {
    const mine = affectedStarts.filter(s => s.kind === kind);
    return mine.length ? `<optgroup label="${START_WORD[kind]}">`
      + mine.map(s => `<option value="${esc(s.ref)}">${esc(s.name)}</option>`).join("")
      + "</optgroup>" : "";
  }).join("");
  renderAffectedVersions();
}

function renderAffectedVersions() {
  const ref = $("affectedStart").value;
  const versions = (affectedStarts.find(s => s.ref === ref) || { versions: [] }).versions;
  $("affectedVersionField").hidden = !versions.length;
  $("affectedVersion").innerHTML = `<option value="">any</option>`
    + versions.map(v => `<option value="${esc(v)}">${esc(v)}</option>`).join("");
}

async function findAffected() {
  const run = ++affectedRun;
  const version = $("affectedVersion").value;
  const query = new URLSearchParams({
    start: $("affectedStart").value + (version ? "@" + version : ""),
    max_depth: $("affectedDepth").value,
  });
  const id = lastResult && lastResult.result_id;
  const at = id ? `/api/results/${encodeURIComponent(id)}/affected` : "/api/demo/affected";
  $("affectedStatus").textContent = "Searching…";
  $("affectedResult").innerHTML = "";
  try {
    const resp = await fetch(`${(lastRequest && lastRequest.api) || apiBase()}${at}?${query}`);
    const data = await resp.json().catch(() => ({}));
    if (run !== affectedRun) return;
    if (!resp.ok) {
      throw new Error(typeof data.detail === "string" ? data.detail : `HTTP ${resp.status}`);
    }
    renderAffected(data);
  } catch (e) {
    if (run === affectedRun) $("affectedStatus").textContent = "Search failed: " + e.message;
  }
}

function renderAffected(report) {
  const { total, direct, indirect, assumed } = report.counts;
  const left = report.truncated.length || report.incomplete.length || report.not_known.length;
  $("affectedStatus").textContent = total
    ? `${total} found: ${direct} direct, ${indirect} indirect`
      + (assumed ? `; ${assumed} only possible` : "") + "."
    : left ? "No use was found, but the search was not complete."
      : "No use was found in the code.";
  const cite = (ev) => forgeLink({ file: ev.file, line_start: ev.line },
    ev.file + (ev.line ? ":" + ev.line : ev.pointer ? "#" + ev.pointer : ""),
    report.source_url_template);
  const step = (s) => `<li>${esc(s.user)} <span class="muted">(${esc(typeWord(s.user_type))})</span> `
    + `${esc(useWord(s.relation))} ${esc(s.used)} `
    + `<span class="muted">(${esc(typeWord(s.used_type))})</span><br>`
    + s.evidence.slice(0, 3).map(cite).join(", ")
    + (s.evidence_total > 3 ? ` and ${Number(s.evidence_total) - 3} more` : "")
    + (s.assumption ? `<div class="muted">Assumed: ${esc(s.assumption)}</div>` : "") + "</li>";
  const notes = [
    ...report.truncated.map(t => `Stopped at the limit of ${Number(t.value)} `
      + `${t.limit === "depth" ? "steps" : "items"}: at least ${Number(t.left)} more not listed.`),
    ...report.not_known.map(g => `Not known: ${esc(g.label)}: ${esc(g.reason)} `
      + g.evidence.slice(0, 1).map(cite).join("")),
    ...report.incomplete.map(line => `Not read: ${esc(line)}`),
  ];
  $("affectedResult").innerHTML =
    (notes.length ? `<ul class="notice affected-notes">${notes.map(n => `<li>${n}</li>`).join("")}</ul>` : "")
    + (total ? `<div class="tablewrap"><table id="affectedTable"><thead><tr><th>Used by</th><th>How</th>`
      + `<th>Why, step by step</th></tr></thead><tbody>`
      + report.items.map(item => `<tr><td>${esc(item.label)} `
        + `<span class="muted">(${esc(typeWord(item.type))})</span></td>`
        + `<td>${item.direct ? "direct" : "indirect"}${item.certain ? "" : ", possible"}</td>`
        + `<td><ol class="affected-path">${item.path.map(step).join("")}</ol></td></tr>`).join("")
      + "</tbody></table></div>" : "");
}

function connectionsHtml(node, links) {
  const out = links.filter(l => l.s.id === node.id), inc = links.filter(l => l.t.id === node.id);
  if (!out.length && !inc.length) {
    return `<div class="dt-find muted">No proven connections. A component is only linked when a`
      + ` scanned line (import, call, lockfile entry) shows the relationship.</div>`;
  }
  const name = (n) => `<strong>${esc(n.label)}</strong> <span class="muted">(${esc(n.type)})</span>`;
  const cite = (l) => (l.evidence.length ? ` <code>${esc(l.evidence[0])}</code>` : "");
  let html = `<div class="dt-find"><strong>Connections</strong><ul class="dt-links">`;
  // Outgoing reads "this <verb> other"; incoming reads "other <verb> this".
  out.forEach(l => { html += `<li>${esc(edgeStyle(l.type).label)} ${name(l.t)}${cite(l)}</li>`; });
  inc.forEach(l => { html += `<li>${name(l.s)} ${esc(edgeStyle(l.type).label)} this${cite(l)}</li>`; });
  return html + `</ul></div>`;
}

function detailShow(node, links, ctx) {
  if (node.change) { changeDetail(node, links || [], ctx); return; }
  const mine = ctx.findings.filter(f => f.entity_id === node.id);
  const paths = ctx.exposure.filter(path =>
    path.prompt_id === node.id || (path.model_ids || []).includes(node.id));
  let html = `<span class="dt-type">${esc(TYPE_LABEL[node.type] || node.type)}</span>`
    + `<h3 class="dt-name">${esc(node.label)}</h3>`
    + `<button type="button" class="ghost small copy-name">Copy name</button>`;
  if (node.provider && node.type !== "prompt") html += `<div class="muted">Provider: ${esc(node.provider)}</div>`;
  if (node.version) html += `<div class="muted">Version: <code>${esc(node.version)}</code></div>`;
  if (node.scope) {
    html += `<div class="muted">${node.scope === "direct" ? "Direct dependency (declared by the "
      + "project)" : "Transitive dependency (resolved by the lockfile)"}</div>`;
  }
  if (node.location) {
    const [file, line] = node.location.split(/:(?=\d)/);
    const [from, to] = (line || "").split("-").map(Number);
    html += `<div>${line ? srcLink({ file, line_start: from, line_end: to || from })
      : `<code>${esc(node.location)}</code>`}</div>`;
  }
  if (node.usage) html += `<div class="muted">${esc(usageLabel(node.usage))}</div>`;
  if (node.source_contexts && node.source_contexts.length) {
    html += `<div class="muted">Context: ${esc(node.source_contexts.join(", "))}</div>`;
  }
  if (node.detectors && node.detectors.length) {
    html += `<div class="muted">Detectors: ${esc(node.detectors.join(", "))}</div>`;
  }
  html += connectionsHtml(node, links || []);
  for (const path of paths) {
    const models = (path.model_names || []).join(", ") || "unresolved model";
    html += `<div class="dt-find"><strong>${path.privileged ? "Privileged exposure" : "Input path"}</strong>`
      + `<div class="muted">${esc(path.source_kind)} &rarr; ${esc(path.sink_kind)}`
      + ` &rarr; ${esc(models)}</div></div>`;
  }
  // The input and the operation of a path are not components: no rule looks at them.
  const component = node.type !== "input" && node.type !== "operation";
  if (!mine.length) {
    if (component) html += `<div class="dt-find muted">No findings on this component.</div>`;
  } else {
    for (const f of mine.slice(0, 5)) {
      html += `<div class="dt-find">${sevTag(f.severity)} <code>${esc(f.rule_id)}</code><br>`
        + `<strong>${esc(f.title)}</strong></div>`;
    }
    if (ctx.detail === "graphDetail") {
      html += `<button type="button" class="link open-findings">Open ${mine.length} finding(s) `
        + `in Findings</button>`;
    }
  }
  openDetail(ctx, html);
  const host = $(ctx.detail);
  host.querySelector(".copy-name").addEventListener("click", (ev) => {
    const done = () => { ev.target.textContent = "Copied"; };
    if (navigator.clipboard) navigator.clipboard.writeText(node.label).then(done, () => {});
  });
  const open = host.querySelector(".open-findings");
  if (open) open.addEventListener("click", () => showFindingsFor(node.label));
}

function filterRows(tableId, searchId, selectId, dataKey, emptyMessage, extraMatch) {
  const table = $(tableId);
  const tbody = table.querySelector("tbody");
  tbody.querySelectorAll(".filter-empty").forEach(row => row.remove());
  const rows = [...tbody.querySelectorAll("tr[data-row='true']")];
  const query = $(searchId).value.trim().toLocaleLowerCase();
  const selected = selectId ? $(selectId).value : "all";
  let visible = 0;
  rows.forEach(row => {
    const matchesText = !query || row.textContent.toLocaleLowerCase().includes(query);
    const matchesSelect = selected === "all" || row.dataset[dataKey] === selected;
    const matchesExtra = !extraMatch || extraMatch(row);
    row.hidden = !(matchesText && matchesSelect && matchesExtra);
    if (!row.hidden) visible += 1;
  });
  if (rows.length && visible === 0) {
    const row = document.createElement("tr");
    row.className = "filter-empty";
    const cell = document.createElement("td");
    cell.colSpan = table.querySelectorAll("thead th").length;
    cell.className = "empty";
    cell.textContent = emptyMessage;
    row.appendChild(cell);
    tbody.appendChild(row);
  }
  return { visible, total: rows.length };
}

function filterFindings() {
  const count = filterRows("findings", "findingSearch", "severityFilter", "severity",
    "No code or configuration findings match the current filters.");
  const query = $("findingSearch").value.trim().toLocaleLowerCase();
  const sev = $("severityFilter").value;
  let cards = 0, shown = 0;
  document.querySelectorAll("#vulnPackages .vuln-card").forEach(card => {
    cards += 1;
    const ok = (!query || card.textContent.toLocaleLowerCase().includes(query))
      && (sev === "all" || card.dataset.severities.split(" ").includes(sev));
    card.hidden = !ok;
    if (ok) shown += 1;
  });
  const total = count.total + (lastResult && lastResult.findings
    ? lastResult.findings.filter(f => f.advisory).length : 0);
  const filtered = query || sev !== "all";
  $("findingCount").textContent = filtered
    ? `${count.visible} code findings and ${shown} of ${cards} packages shown`
    : plural(total, "finding");
}

function filterInventory() {
  const reach = $("reachFilter").value;
  const context = $("contextFilter").value;
  filterRows("inventory", "inventorySearch", "typeFilter", "type",
    "No components match the current filters.",
    (row) => (reach === "all" || row.dataset.reach === reach)
      && (context === "all" || row.dataset.contexts.split(" ").includes(context)));
}

$("scan").addEventListener("click", scan);
$("showPackages").addEventListener("change", renderUsageMap);
$("exploreDemo").addEventListener("click", () => exploreDemo());
$("demoFix").addEventListener("click", () => exploreDemo("python", "fixed"));
$("demoFull").addEventListener("click", () => {
  history.pushState(null, "", "#analyze");
  runDemo();
});
$("loadExample").addEventListener("click", () => {
  $("repo").value = EXAMPLE_REPOSITORY;
  $("repoRef").value = "";
  $("repo").removeAttribute("aria-invalid");
  setStatus("Example added. Press Analyze to start.", false);
  $("scan").focus();
});
$("saveApiEndpoint").addEventListener("click", saveApiEndpoint);
$("apiEndpoint").addEventListener("keydown", (e) => {
  if (e.key === "Enter") saveApiEndpoint();
});
$("download").addEventListener("click", download);
$("downloadCdx").addEventListener("click", downloadCycloneDX);
$("downloadSarif").addEventListener("click", downloadSarif);
$("downloadInventory").addEventListener("click", downloadInventory);
$("repo").addEventListener("input", () => {
  $("repo").removeAttribute("aria-invalid");
});
$("repo").addEventListener("keydown", (e) => { if (e.key === "Enter") scan(); });
$("findingSearch").addEventListener("input", filterFindings);
$("severityFilter").addEventListener("change", filterFindings);
$("inventorySearch").addEventListener("input", filterInventory);
$("typeFilter").addEventListener("change", filterInventory);
$("reachFilter").addEventListener("change", filterInventory);

// ── compare revisions ─────────────────────────────────────────────────────────
// Same engine as `aibom diff` and POST /api/diff; this only renders the payload.
const EVIDENCE_LABEL = { proven_static: "Proven statically", potential: "Potential",
  unknown: "Unknown" };
const ROLE_LABEL = { source: "Untrusted input", flow: "Flow", privileged_prompt: "Privileged prompt",
  prompt: "User message", agent: "Agent",
  model: "Model", tool: "Bound tool", operation: "Operation" };
const PATH_KINDS = ["impact_path_added", "impact_path_changed", "impact_path_unresolved",
  "impact_path_reduced", "impact_path_removed"];
const COMPARE_BUTTONS = ["exploreDemo", "compareRun"];
let compareNodes = [];

function setCompareStatus(msg, isErr) {
  const s = $("compareStatus"); s.textContent = msg; s.className = "status" + (isErr ? " err" : "");
}

function revisionLabel(target) {
  if (typeof target === "string" && target.startsWith("built-in://")) {
    const parts = target.replace("built-in://", "").split("/");
    return parts[2] === "fixed" ? "bundled fixed revision" : parts[2] || "revision";
  }
  return repoLabel(target);
}

async function runCompare(button, busyLabel, status, request, demo) {
  const original = button.innerHTML;
  COMPARE_BUTTONS.forEach((id) => { $(id).disabled = true; });
  button.textContent = busyLabel;
  $("compareSection").setAttribute("aria-busy", "true");
  setCompareStatus(status, false);
  try {
    const body = await request();
    renderCompare(body, demo);
    setCompareStatus("", false);
    showResult($("compareResult"));
  } catch (e) {
    setCompareStatus("The comparison could not be completed: " + e.message, true);
    if (e instanceof BackendUnavailable) showApiEndpointField();
  } finally {
    COMPARE_BUTTONS.forEach((id) => { $(id).disabled = false; });
    button.innerHTML = original;
    $("compareSection").removeAttribute("aria-busy");
  }
}

function showResult(area) {
  placeDemo();
  const behavior = window.matchMedia("(prefers-reduced-motion: reduce)").matches
    ? "auto" : "smooth";
  area.scrollIntoView({ behavior, block: "start" });
  area.focus({ preventScroll: true });
}

// The one demo of the page: two bundled revisions with the same components. It
// is analyzed by this server when it is opened, without network or a model.
// The other bundled pairs have no button; `?demo=` opens them (see the docs).
function exploreDemo(language = "python", revision = "candidate") {
  location.hash = "compare";
  showView("compare");
  const query = `language=${language}&scenario=cross-file&revision=${revision}`;
  return runCompare($("exploreDemo"), "Analyzing…", "Analyzing the two bundled revisions…",
    () => postJson(apiBase() + "/api/diff/demo?" + query), revision === "fixed" ? "fixed" : "demo");
}

function compareRepo() {
  const repo = $("compareRepo").value.trim();
  const base = $("compareBase").value.trim();
  const head = $("compareHead").value.trim();
  if (!isRepositoryUrl(repo) || !base || !head) {
    setCompareStatus("Enter a repository URL and both refs to compare.", true);
    return Promise.resolve();
  }
  return runCompare($("compareRun"), "Comparing…",
    `Cloning ${repoLabel(repo)} at ${base} and ${head}…`,
    () => postJson(apiBase() + "/api/diff",
      { repo_url: repo, base_ref: base, head_ref: head }), null);
}

function renderCompare(body, demo) {
  const drift = body.drift || {};
  $("privResult").hidden = true;
  $("compareResult").hidden = false;
  $("compareOverline").textContent = demo ? "Bundled demo" : repoLabel(drift.baseline_target || "");
  const side = (target) => (demo ? revisionLabel(target) : String(target || "").split("@").pop());
  $("compareRevisions").textContent = `${side(drift.baseline_target)} → ${side(drift.candidate_target)}`;
  renderVerdicts(drift, body);
  $("demoNext").hidden = !demo;
  $("demoFix").hidden = demo === "fixed";
  renderRevision($("baselineCard"), "Baseline", body.baseline, body.baseline_paths);
  renderRevision($("candidateCard"), "Candidate", body.candidate, body.candidate_paths);
  renderChangeGraph(body.change_graph, (body.candidate || {}).graph);
  const changes = drift.changes || [];
  const paths = changes.filter(c => PATH_KINDS.includes(c.kind));
  const others = changes.filter(c => !PATH_KINDS.includes(c.kind));
  compareNodes = [];
  $("pathChanges").innerHTML = paths.map((change) => pathChangeHtml(change, body)).join("");
  $("pathChanges").querySelectorAll(".path-node").forEach((node) => {
    node.addEventListener("click", () => showNode(node));
  });
  renderSourceChanges(body, paths);

  $("compareCapabilities").innerHTML = toolChangesHtml(body.capabilities, CAPABILITY_VIEW);
  setFold("foldCapabilities", ...reportState(body.capabilities));
  $("compareMcp").innerHTML = toolChangesHtml(body.mcp, MCP_VIEW);
  setFold("foldMcp", ...reportState(body.mcp));
  const priv = body.agent_privileges;
  const permissions = priv && priv.status === "evaluated" ? priv.report.changes || [] : [];
  $("comparePrivileges").innerHTML = priv && priv.status === "evaluated"
    ? privilegeChangesHtml(permissions, {}) + `<p class="caption">Judged against the supplied `
      + `identity policies only, not AWS effective authorization.</p>`
    : `<p class="caption">${esc((priv && priv.reason) || NO_IDENTITY)}</p>`;
  setFold("foldPrivileges", ...(!priv || priv.status === "not_evaluated" ? ["Not evaluated"]
    : priv.status === "failed" ? ["Analysis failed"]
      : [permissions.length ? plural(permissions.length, "change") : "No change", permissions.length]));
  const rows = others.map(change => {
    const evidence = (change.after_evidence && change.after_evidence[0])
      || (change.before_evidence && change.before_evidence[0]);
    return `<tr><td>${sevTag(change.severity)}</td>`
      + `<td><strong>${esc(change.title)}</strong><br>${esc(change.description)}`
      + `</td><td><code>${esc(change.kind)}</code></td>`
      + `<td><code>${esc(evLoc(evidence))}</code>${change.evidence_level
        ? "<br>" + evidenceTag(change.evidence_level) : ""}</td></tr>`;
  });
  $("otherChanges").querySelector("tbody").innerHTML = rows.length ? rows.join("")
    : `<tr><td colspan="4" class="empty">No other change.</td></tr>`;
  setFold("foldOther", rows.length ? plural(rows.length, "change") : "No change", rows.length);
  const graph = body.change_graph;
  setFold("foldMap", ...(!graph ? ["Candidate only"]
    : graph.status === "changed" ? ["Changed", 1]
      : [{ review_required: "Review required", no_change: "No change" }[graph.status]
        || "No change found"]));
}

// The header of a panel already says what is inside. "Not evaluated",
// "No change" and "No change found" are three different answers.
function setFold(id, state, isNew) {
  const label = $(id).querySelector(".fold-state");
  label.textContent = state;
  label.classList.toggle("is-new", Boolean(isNew));
  $(id).open = Boolean(isNew); // what changed is shown, the rest stays one line
}
function reportState(report) {
  if (!report || report.status === "not_evaluated") return ["Not evaluated"];
  if (report.status === "failed") return ["Not compared"];
  const n = (report.changes || []).length;
  if (n) return [plural(n, "change"), n];
  return [report.status === "no_change" ? "No change" : "No change found"];
}
const NO_IDENTITY = "No identity policy to compare. Agents need an aibom-identity.yaml that maps "
  + "them to IAM policy files.";

// What each tool does, on what, and whether a person is asked first.
const CAPABILITY_VIEW = {
  id: "capabilityChanges", owner: "Agent → tool",
  missing: "Not read in the candidate",
  not_evaluated: "This backend did not compare what agents can do.",
  no_change: "No agent capability changed.",
  no_change_found: "No capability change was found in what could be read.",
};
// What the recorded tools/list of each MCP server says (aibom-mcp.json).
const MCP_VIEW = {
  id: "mcpChanges", owner: "Server → tool",
  missing: "Not in the candidate's manifest",
  not_evaluated: "Neither revision has a recorded tool list (aibom-mcp.json).",
  no_change: "The recorded MCP servers did not change.",
  no_change_found: "No MCP change was found in what was retrieved.",
};

function toolChangesHtml(report, view) {
  if (!report || report.status === "not_evaluated") {
    return `<p class="caption">${esc((report && report.reason) || view.not_evaluated)}</p>`;
  }
  if (report.status === "failed") {
    return `<p class="caption">Not compared: ${esc(report.reason || "")}.</p>`;
  }
  const side = (items) => items.length
    ? items.map(item => `<code>${esc(item)}</code>`).join("<br>") : "—";
  const rows = (report.changes || []).map(change => {
    const cited = change.after_evidence.length ? change.after_evidence : change.before_evidence;
    const owner = change.agent || change.server || "—";
    return `<tr><td>${sevTag(change.severity)}</td>`
      + `<td><strong>${esc(change.title)}</strong><br>${esc(change.description)}`
      + (change.details || []).map(item => `<br><code>${esc(item)}</code>`).join("")
      + `${change.confirmed ? "" : `<br><span class="evidence-tag">review required</span>`}</td>`
      + `<td>${esc(owner)}${change.tool ? ` → <code>${esc(change.tool)}</code>` : ""}</td>`
      + `<td>${side(change.before)}</td><td>${side(change.after)}</td>`
      + `<td>${cited.map(item => esc(item.file + (item.line ? ":" + item.line
        : item.pointer ? "#" + item.pointer : ""))).join("<br>") || "—"}</td></tr>`;
  });
  const missing = (report.incomplete || []).length
    ? `<p class="caption">${view.missing}: ${esc(report.incomplete.join("; "))}.</p>` : "";
  if (!rows.length) {
    return `<p class="caption">${view[report.status] || ""}</p>` + missing;
  }
  return `<div class="tablewrap"><table id="${view.id}"><thead><tr>`
    + `<th>Severity</th><th>Change</th><th>${view.owner}</th><th>Before</th><th>After</th>`
    + `<th>Evidence</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>` + missing;
}

function renderVerdicts(drift, body) {
  const bom = drift.bom;
  const types = bom ? (bom.compared_types || []).join(", ") : "";
  if (bom && bom.identical) {
    setMetric("bomVerdict", "Component changes", 0,
      `Compared components identical (${bom.candidate_components}): ${types}`);
  } else if (bom) {
    const delta = [...bom.added.map(x => "+" + x), ...bom.removed.map(x => "−" + x),
      ...bom.changed.map(x => "~" + x)];
    setMetric("bomVerdict", "Component changes", delta.length,
      delta.slice(0, 4).join(", ") + (delta.length > 4 ? ` +${delta.length - 4} more` : ""));
  } else setMetric("bomVerdict", "Component changes", "Not evaluated", "");

  const changes = drift.changes || [];
  const added = changes.filter(c => c.kind === "impact_path_added");
  const unresolved = changes.filter(c => c.kind === "impact_path_unresolved");
  const other = changes.filter(c => PATH_KINDS.includes(c.kind)).length - added.length - unresolved.length;
  const missed = drift.unanalyzed_files || [];
  const notes = [
    added.length ? `${added.filter(c => c.evidence_level === "proven_static").length} proven statically` : "",
    other ? `${other} changed or removed` : "",
    unresolved.length ? `${unresolved.length} unresolved, not proven either way` : "",
    drift.analysis_incomplete ? `${plural(missed.length, "file")} not analyzed: `
      + missed.slice(0, 2).join(", ") + (missed.length > 2 ? ", …" : "") : "",
  ].filter(Boolean).join(" · ");
  setMetric("boundaryVerdict", "New attack paths",
    !added.length && drift.analysis_incomplete ? "Not fully analyzed" : added.length,
    notes || "No new path from untrusted input to a tool", drift.security_boundary_changed);

  const priv = body.agent_privileges;
  const tools = (body.capabilities || {}).changes || [];
  const also = tools.length ? plural(tools.length, "agent capability change") : "";
  if (priv && priv.status === "evaluated") {
    const list = priv.report.changes || [];
    const gated = list.filter(c => c.gates).length;
    setMetric("privilegeVerdict", "Permission changes", list.length, [
      gated ? `${gated} added privilege` : list.length ? "review only" : "No change in the supplied policies",
      also].filter(Boolean).join(" · "), gated > 0);
  } else {
    setMetric("privilegeVerdict", "Permission changes",
      priv && priv.status === "failed" ? "Analysis failed" : "Not evaluated",
      also || (priv && priv.status === "failed" ? priv.reason : "No identity policy to compare"));
  }
}

function renderRevision(card, title, summary, paths) {
  if (!summary) { card.innerHTML = ""; return; }
  const counts = Object.entries(summary.counts || {})
    .filter(([kind, count]) => count && kind !== "prompt")
    .map(([kind, count]) => `${count} ${kind}`).join(" · ");
  const impact = (paths && paths.impact) || [];
  const unresolved = (paths && paths.unresolved) || [];
  const items = [...impact.map(p => `<li>${sevTag(p.severity)} ${evidenceTag(p.evidence_level)}`
      + ` ${esc(p.source_kind)} → ${esc(p.route_label || "privileged instructions")}`
      + ` → ${esc(p.tool_names.join(", "))}</li>`),
    ...unresolved.map(p => `<li>${evidenceTag("unknown")} ${esc(p.sink_kind)} → `
      + `${esc(p.tool_names.join(", "))}</li>`)];
  const head = summary.headline || {};
  const score = summary.score || {};
  card.innerHTML = `<h4>${esc(title)}</h4>`
    + `<p class="revision-target">${esc(revisionLabel(summary.target))}</p>`
    + `<div>${esc(counts || "no components")}</div>`
    + `<div><strong>${esc(head.label || "")}</strong> · ${summary.findings} finding(s)`
    + `${score.overall != null ? ` <span class="muted">· hygiene ${score.overall}</span>` : ""}</div>`
    + `<div><strong>${impact.length}</strong> agent capability path(s)</div>`
    + (items.length ? `<ul>${items.join("")}</ul>` : "");
}

function sevTag(severity) {
  return `<span class="sev" data-severity="${esc(severity)}">${esc(severity)}</span>`;
}

function evidenceTag(level) {
  const key = EVIDENCE_LABEL[level] ? level : "unknown";
  return `<span class="evidence-tag ${key}">${EVIDENCE_LABEL[key]}</span>`;
}

const PATH_TITLE = { impact_path_added: "New attack path", impact_path_changed: "Changed attack path",
  impact_path_unresolved: "Unresolved input to a privileged agent",
  impact_path_reduced: "Reduced attack path", impact_path_removed: "Removed attack path" };
const ROLE_ICON = { source: "input", flow: "arrow", privileged_prompt: "prompt", prompt: "prompt",
  agent: "agent", model: "model", tool: "tool", operation: "operation" };
const placeOf = (node) => (node.file ? `${node.file}${node.line ? ":" + node.line : ""}` : "location unresolved");

// The lines one revision has and the other has not, as "file:line".
function changedLines(body, kind) {
  const found = new Set();
  for (const file of (body.source_changes || {}).files || []) {
    for (const line of file.lines) {
      if (line.kind === kind) found.add(`${file.file}:${kind === "added" ? line.after : line.before}`);
    }
  }
  return found;
}

// The same place of the path in the other revision, when that revision's own
// result has it. `null`: that result says nothing about it, so nothing is claimed.
function counterpart(node, body, side) {
  const graph = body.change_graph;
  const found = (item) => {
    const own = item[side];
    if (!own) return { absent: true };
    const at = (own.evidence || [])[0] || {};
    return { role: node.role, label: node.label, file: at.file, line: at.line, status: "proven_static" };
  };
  const nodes = (graph && graph.nodes) || [];
  if (node.role === "model") {
    const item = nodes.find(n => n.type === "model" && n.label === node.label);
    return item ? found(item) : null;
  }
  if (node.role === "tool") {
    const item = nodes.find(n => n.type === "tool" && n.label.split("@")[0] === node.label);
    return item ? found(item) : null;
  }
  if (node.role === "privileged_prompt" || node.role === "prompt") {
    const cites = (own) => ((own || {}).evidence || []).some(ev => ev.file === node.file && ev.line === node.line);
    const item = nodes.find(n => n.type === "prompt" && (cites(n.before) || cites(n.after)));
    return item ? found(item) : null;
  }
  if (node.role === "operation") {
    const owners = (body.capabilities || {})[side === "before" ? "baseline" : "candidate"];
    for (const owner of owners || []) {
      for (const tool of owner.tools || []) {
        for (const item of tool.capabilities || []) {
          const at = (item.evidence || []).find(ev => ev.file === node.file);
          if (item.operation === node.label && at) {
            const exact = item.evidence.find(ev => ev.file === node.file && ev.line === node.line) || at;
            return { role: node.role, label: node.label, file: exact.file, line: exact.line,
              status: "proven_static" };
          }
        }
      }
    }
  }
  return null;
}

function pathNodeHtml(node, state) {
  const id = compareNodes.length;
  compareNodes.push(state);
  const role = ROLE_LABEL[node.role] || node.role;
  const where = placeOf(node);
  const label = state.label || node.label;
  return `<button type="button" class="path-node role-${esc(node.role)} ${esc(node.status)}`
    + `${state.risk ? " is-risk" : ""}" data-node="${id}" aria-pressed="false" `
    + `aria-label="${esc(`${state.side}, ${role}: ${label}, ${where}`)}">`
    + `${icon(ROLE_ICON[node.role] || "arrow")}<span class="what"><b title="${esc(label)}">${esc(label)}</b>`
    + `<small title="${esc(where)}">${esc(where)}</small></span>`
    + `<span class="role">${esc(state.tag || role)}</span></button>`;
}

// One revision's side of a path. `other` is the side it is compared with.
function flowHtml(nodes, side, change, view, risk, touched) {
  let gap = false;
  return `<ol class="flow">` + nodes.map((node, index) => {
    if (node.gap) {
      gap = true;
      return `<li class="${index ? "link-none" : ""}"><div class="flow-gap" style="--rows:${node.rows || 1}">${esc(node.gap)}</div></li>`;
    }
    const open = node.status === "unknown";
    const link = gap ? "link-none" : open ? "link-open" : risk ? "link-risk" : "";
    gap = false;
    // Red marks what the change brought: where input enters, and the line that lets it through.
    const entry = risk && (node.role === "source" || touched.has(placeOf(node)));
    return `<li class="${link}">` + pathNodeHtml(node, { node, side, change, risk: entry,
      limitations: view.limitations || [], tag: touched.has(placeOf(node)) ? "Changed line" : "",
      label: node.role === "flow" ? node.detail || node.label : "" }) + `</li>`;
  }).join("") + `</ol>`;
}

function pathChangeHtml(change, body) {
  const details = change.details || {};
  const gone = change.kind === "impact_path_removed";
  const after = gone ? null : details.after || details;
  const before = gone ? details.before || details : details.before || null;
  const view = after || before;
  const added = changedLines(body, "added"), removed = changedLines(body, "removed");
  // The steps in between are in the list below; the drawing keeps the one the change touched.
  const shown = (nodes, touched) => (nodes || []).filter(n => n.role !== "flow" || touched.has(placeOf(n)));
  // As tall as the input and the changed lines opposite, so that the rows below line up.
  const missing = (node, nodes) => node.role === "source" ? { gap: "No untrusted input proven",
    rows: 1 + nodes.filter(n => n.role === "flow").length } : null;
  const mirror = (nodes, side) => nodes.filter(n => n.role !== "flow").map(node => {
    const same = missing(node, nodes) || counterpart(node, body, side);
    return !same ? { gap: `${ROLE_LABEL[node.role] || node.role}: not compared` }
      : same.absent ? { gap: `${ROLE_LABEL[node.role] || node.role}: not in this revision` } : same;
  });
  const risky = ["impact_path_added", "impact_path_changed"].includes(change.kind)
    && (change.severity === "critical" || change.severity === "high");
  const left = before ? shown(before.nodes, removed) : mirror(shown(after.nodes, added), "before");
  const right = after ? shown(after.nodes, added) : mirror(shown(before.nodes, removed), "after");
  const steps = (view.nodes || []).map(node => `<li>${esc(ROLE_LABEL[node.role] || node.role)}: `
    + `${esc(node.label)}${node.role === "flow" && node.detail ? ` (${esc(node.detail)})` : ""} `
    + `<code>${esc(placeOf(node))}</code></li>`).join("");
  const facts = [["Severity", sevTag(change.severity)],
    ["Evidence", evidenceTag(change.evidence_level)]];
  if (view.cross_file) facts.push(["Scope", "Cross-file"]);
  // Said once: most descriptions already name the consequence, and a removed path has none.
  const consequence = gone || change.description.includes(view.potential_consequence)
    ? "" : view.potential_consequence;
  const meaning = [["Boundary", view.changed_boundary], ["Could", consequence]]
    .filter(([, text]) => text).map(([name, text]) => `<strong>${name}</strong> ${esc(text)}`).join(" \u00b7 ");
  return `<article class="path-change"><header><h3>${esc(PATH_TITLE[change.kind] || change.title)}</h3>`
    + `<dl class="path-facts">${facts.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join("")}</dl>`
    + `</header><p>${esc(change.description)}</p>`
    + (meaning ? `<p class="caption">${meaning}</p>` : "")
    + `<div class="before-after"><section class="side" aria-label="Before"><h4>Before</h4>`
    + `${flowHtml(left, "Before", change, view, false, before ? removed : new Set())}</section>`
    + `<section class="side" aria-label="After"><h4>After</h4>`
    + `${flowHtml(right, "After", change, view, risky, added)}</section></div>`
    + `<div class="node-detail" hidden></div>`
    + `<details class="disclosure"><summary>${icon("chevron")}All ${(view.nodes || []).length} steps and limits</summary>`
    + `<ol class="steps">${steps}</ol>`
    + (view.limitations || []).map(item => `<p class="caption">${esc(item)}</p>`).join("")
    + `</details></article>`;
}

function showNode(button) {
  const entry = compareNodes[Number(button.dataset.node)];
  if (!entry) return;
  const again = button.getAttribute("aria-pressed") === "true";
  $("pathChanges").querySelectorAll(".path-node").forEach((item) => {
    item.setAttribute("aria-pressed", String(item === button && !again));
  });
  $("pathChanges").querySelectorAll(".node-detail").forEach(item => { item.hidden = true; });
  if (again) return;
  const { node, side, limitations } = entry;
  const templates = (changeGraph || {}).source_url_templates || {};
  const detail = button.closest(".path-change").querySelector(".node-detail");
  detail.hidden = false;
  detail.innerHTML = `<h4>${esc(ROLE_LABEL[node.role] || node.role)}: ${esc(node.label)}</h4>`
    + `<dl><dt>Revision</dt><dd>${side}</dd><dt>Location</dt><dd>${node.file
      ? forgeLink({ file: node.file, line_start: node.line }, placeOf(node),
        templates[side === "Before" ? "baseline" : "candidate"]) : "unresolved"}</dd>`
    + `<dt>Evidence</dt><dd>${evidenceTag(node.status)}</dd>`
    + (node.detail ? `<dt>Detail</dt><dd>${esc(node.detail)}</dd>` : "")
    + (limitations.length ? `<dt>Limits</dt><dd>${limitations.map(esc).join("<br>")}</dd>` : "")
    + `</dl>`;
}

// The changed lines of the files the result cites, from the two analyzed revisions.
function renderSourceChanges(body, paths) {
  const host = $("sourceChanges");
  const report = body.source_changes;
  if (!paths.length) { host.innerHTML = ""; return; }
  if (!report) {
    host.innerHTML = `<h3>Source change</h3><p class="caption">This backend does not return source lines.</p>`;
    return;
  }
  const cited = { added: new Set(), removed: new Set() };
  for (const change of paths) {
    const details = change.details || {};
    const gone = change.kind === "impact_path_removed";
    const mark = (view, key) => ((view || {}).nodes || []).forEach(n => cited[key].add(placeOf(n)));
    if (gone) mark(details.before || details, "removed");
    else { mark(details.after || details, "added"); mark(details.before, "removed"); }
  }
  const templates = (body.change_graph || {}).source_url_templates || {};
  const files = report.files.map(file => {
    const rows = file.lines.map(line => {
      if (line.kind === "gap") return `<tr class="d-gap"><td colspan="4"></td></tr>`;
      const at = line.kind === "removed" ? line.before : line.after;
      const on = line.kind !== "context" && cited[line.kind].has(`${file.file}:${at}`);
      return `<tr class="d-${line.kind}${on ? " is-cited" : ""}"><td class="ln">${line.before ?? ""}</td>`
        + `<td class="ln">${line.after ?? ""}</td><td class="mk">`
        + `${{ added: "+", removed: "−" }[line.kind] || ""}`
        + `${on ? `<span class="visually-hidden">on the path</span>` : ""}</td>`
        + `<td class="tx">${esc(line.text).replaceAll("&lt;text omitted&gt;",
          `<span class="omitted">&lt;text omitted&gt;</span>`)}</td></tr>`;
    }).join("");
    const first = (file.lines.find(l => l.kind === "added") || {}).after;
    return `<figure class="diff"><figcaption>${forgeLink({ file: file.file, line_start: first }, file.file,
      templates[file.status === "removed" ? "baseline" : "candidate"])}`
      + `<span class="muted">${esc(file.status)}${file.truncated ? ", first lines only" : ""}</span></figcaption>`
      + `<div class="diff-body" tabindex="0" role="region" aria-label="Changes in ${esc(file.file)}"><table>`
      + `<tbody>${rows}</tbody></table></div></figure>`;
  }).join("");
  const notes = [
    report.files.length || report.not_available.length ? "" : "No cited file changed.",
    report.files.some(f => f.lines.some(l => /<(text omitted|redacted)>/.test(l.text)))
      ? "Prompt text, prose and credentials are omitted." : "",
    report.not_available.length ? `Not shown: ${report.not_available.join(", ")}.` : "",
    report.other_changed_files ? `${plural(report.other_changed_files, "other changed file")} not cited by this result.` : "",
  ].filter(Boolean).join(" ");
  host.innerHTML = `<h3>Source change</h3>${files}${notes ? `<p class="caption">${esc(notes)}</p>` : ""}`;
}

$("compareRun").addEventListener("click", compareRepo);

// ── agent security: agent → MCP server → tool → operation → identity ───────────
// Renders the AgentSecurityReport the backend returns (`aibom scan --agent-security`).
// Nothing here infers anything: verdicts, unknowns and evidence come from the report.
const SEC_COL = { agent: 0, mcp_client: 0, mcp_server: 1, tool: 2, operation: 3, identity: 4 };
const SEC_COL_TITLE = ["Agent", "MCP server", "Tool", "Cloud operation", "Identity"];
const SEC_STRUCT_EDGES = new Set(["BINDS_TOOL", "CONNECTS_MCP", "CONFIGURES_MCP", "EXPOSES_TOOL",
  "REACHES_OPERATION"]);
const VERDICT_RANK = { potentially_allowed: 0, unknown: 1,
  no_matching_allow_in_supplied_policies: 2, explicitly_denied: 3 };
const VERDICT_LABEL = { potentially_allowed: "potentially allowed",
  explicitly_denied: "explicitly denied",
  no_matching_allow_in_supplied_policies: "no matching allow", unknown: "unknown" };
const HAZARD_SEV = { list: "low", read: "medium", write: "high", delete: "high",
  secrets_read: "high", admin: "critical" };
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const UNKNOWN_REASON = {
  identity_unmapped: "Agent has no identity mapping in aibom-identity.yaml, so its cloud "
    + "permissions cannot be evaluated. Verdicts stay Unknown; the role is never guessed.",
  mcp_server_identity_unmapped: "MCP server has no identity mapping, so its tools' cloud "
    + "operations cannot be evaluated.",
  remote_server_tools_unknown: "Remote MCP server (SSE / HTTP): its tools are not in this "
    + "repository and servers are never contacted.",
  server_outside_analyzed_sources: "MCP server launched from outside the repository.",
  mcp_tool_filter_unresolved: "tool_filter is not a literal; every tool is treated as exposed.",
  mcp_servers_not_a_literal_list: "mcp_servers is built dynamically; connections not resolved.",
  delegate_unresolved: "Handoff / agent-as-tool target could not be resolved statically.",
  tool_definition_unresolved: "A tool bound to the agent could not be traced to its code.",
  policy_unparsable: "An identity policy file could not be parsed.",
};

function verdictTag(verdict) {
  return `<span class="verdict-tag v-${esc(verdict)}">${esc(VERDICT_LABEL[verdict] || verdict)}</span>`;
}
function secLoc(ev) {
  if (!ev) return "";
  return ev.file + (ev.line ? ":" + ev.line : "") + (ev.pointer ? "#" + ev.pointer : "");
}
function uniqueLocs(list, limit) {
  return [...new Set((list || []).map(secLoc).filter(Boolean))].slice(0, limit || 6);
}

function findingThreeParts(f) {
  const where = [f.source_kind, f.sink_kind].filter(Boolean).join(" → ");
  const locs = (f.source_evidence || []).slice(0, 3).map(srcLink).join(", ");
  const impact = esc(f.description)
    + (f.trust_boundary ? ` <span class="muted">Trust boundary: ${esc(trustBoundaryLabel(f.trust_boundary))}.</span>` : "");
  const steps = (f.data_flow_path || []).slice(0, 6).map(step =>
    `${step.operation}${step.symbol ? " " + step.symbol : ""} @ ${step.file}${step.line ? ":" + step.line : ""}`);
  const level = f.evidence_level
    ? evidenceTag(f.evidence_level)
    : `<span class="evidence-tag" title="A deterministic rule matched the code or manifest at these lines">Rule match</span>`;
  const count = (f.source_evidence || []).length;
  const evidence = `${level} ${where ? `<code>${esc(where)}</code> ` : ""}`
    + (steps.length ? `<br><span class="muted">${esc(steps.join(" → "))}</span>`
      : `<span class="muted">matched at ${count} source location(s)${locs ? ": " : ""}</span>${locs}`);
  return `<div class="f3"><span class="f3-label">Impact</span><div>${impact}</div>`
    + `<span class="f3-label">Evidence</span><div>${evidence}</div>`
    + `<span class="f3-label">Fix</span><div>${esc(f.remediation)}</div></div>`;
}

function usageCell(e, reach) {
  if (reach === "n/a") return `<span class="muted">—</span>`;
  // Unknown is not unreachable: static analysis could not connect it either way.
  return reach === "true" ? "Reachable" : reach === "false" ? "Not reachable"
    : `<span class="muted">${esc(reach.charAt(0).toUpperCase() + reach.slice(1))}</span>`;
}

function selectTab(name) {
  document.querySelectorAll(".result-tab").forEach(tab => {
    const on = tab.dataset.tab === name;
    tab.setAttribute("aria-selected", String(on));
    tab.tabIndex = on ? 0 : -1;
  });
  document.querySelectorAll(".tab-panel").forEach(panel => {
    panel.hidden = panel.dataset.panel !== name;
  });
  if (name === "deps" && !$("depsMap").hidden) drawDepsGraph();
}
document.querySelectorAll(".result-tab").forEach(tab => {
  tab.addEventListener("click", () => selectTab(tab.dataset.tab));
});
document.querySelector(".tablist").addEventListener("keydown", (ev) => {
  const tabs = [...document.querySelectorAll(".tablist .result-tab:not([hidden])")];
  const step = { ArrowRight: 1, ArrowLeft: -1 }[ev.key];
  if (!step) return;
  ev.preventDefault();
  const next = tabs[(tabs.indexOf(document.activeElement) + step + tabs.length) % tabs.length];
  selectTab(next.dataset.tab);
  next.focus();
});

function secModel(report, names) {
  const nodes = new Map(), edges = new Map();
  for (const n of report.nodes || []) {
    if (!(n.kind in SEC_COL)) continue;
    nodes.set(n.id, { id: n.id, kind: n.kind, label: n.label,
      unresolved: n.resolution_status !== "resolved" && n.kind !== "operation",
      evidence: [...(n.evidence || [])], paths: [], record: null, dormant: false });
  }
  const node = (id, kind, label) => {
    if (!nodes.has(id)) {
      nodes.set(id, { id, kind, label, unresolved: false, evidence: [], paths: [], record: null,
        dormant: false });
    }
    return nodes.get(id);
  };
  const edge = (source, target, kind) => {
    if (!nodes.has(source) || !nodes.has(target)) return null;
    const id = source + "→" + target;
    if (!edges.has(id)) edges.set(id, { id, source, target, kind, evidence: [], verdict: null,
      dormant: false });
    return edges.get(id);
  };
  for (const e of report.edges || []) {
    if (!SEC_STRUCT_EDGES.has(e.kind)) continue;
    const made = edge(e.source, e.target, e.kind);
    if (!made) continue;
    made.evidence.push(...(e.evidence || []));
    if (e.kind === "EXPOSES_TOOL" || e.kind === "BINDS_TOOL") {
      nodes.get(e.target).evidence.push(...(e.evidence || []));
    }
  }
  const exposed = new Set();
  for (const a of report.agents || []) {
    const n = node(a.id, "agent", a.display_name || a.source);
    n.record = a;
    (a.tool_ids || []).forEach(id => exposed.add(id));
    (a.mcp_tool_ids || []).forEach(id => exposed.add(id));
  }
  for (const server of report.mcp_servers || []) {
    const n = node(server.id, "mcp_server", server.name || server.file);
    n.record = server;
    for (const tool of server.tools || []) {
      const t = node(tool.tool_id, "tool", tool.name);
      t.record = tool;
      edge(server.id, tool.tool_id, "EXPOSES_TOOL");
    }
  }
  // An MCP tool no analyzed agent is connected to is defined, not exposed.
  for (const e of edges.values()) {
    if (e.kind === "EXPOSES_TOOL" && !exposed.has(e.target)) {
      e.dormant = true;
      nodes.get(e.target).dormant = true;
    }
  }
  for (const op of report.operations || []) {
    const n = node(`operation:${op.action}|${op.resource}`, "operation", `${op.action}`);
    n.op = op;
    n.evidence.push(...(op.evidence || []));
    const e = edge(op.tool_id, n.id, "REACHES_OPERATION");
    if (e && nodes.get(op.tool_id) && nodes.get(op.tool_id).dormant) e.dormant = true;
  }
  for (const p of report.capability_paths || []) {
    const opId = `operation:${p.action}|${p.resource}`;
    const op = node(opId, "operation", p.action);
    const identityId = p.identity_id || "identity:unmapped";
    const identity = node(identityId, "identity", p.identity_id || "unmapped identity");
    if (!p.identity_id) identity.unresolved = true;
    for (const id of [opId, identityId, p.tool_id, p.agent_id, p.mcp_server_id]) {
      if (id && nodes.has(id)) nodes.get(id).paths.push(p);
    }
    const e = edge(opId, identityId, "EVALUATED_AS");
    if (e && (e.verdict == null || VERDICT_RANK[p.verdict] < VERDICT_RANK[e.verdict])) {
      e.verdict = p.verdict;
    }
    if (!op.op) op.hazard = p.hazard;
  }
  for (const n of nodes.values()) {
    if (n.kind === "operation") {
      n.label = n.label.split(" ")[0];
      n.hazard = n.hazard || (n.op && n.op.hazard);
    }
  }
  // The report labels an unresolved tool by its inventory id; show the inventory name.
  for (const n of nodes.values()) {
    if (n.kind === "tool" && names && names[n.id] && n.label === n.id) {
      n.label = names[n.id].split("@")[0];
    }
  }
  // Operation nodes nobody reaches and identities nobody evaluates add only noise.
  for (const [id, n] of nodes) {
    const linked = [...edges.values()].some(e => e.source === id || e.target === id);
    if (!linked && (n.kind === "operation" || n.kind === "identity")) nodes.delete(id);
  }
  return { nodes, edges, report };
}

function secLayout(model) {
  const used = [...new Set([...model.nodes.values()].map(n => SEC_COL[n.kind]))].sort();
  const colOf = (n) => used.indexOf(SEC_COL[n.kind]);
  const W_NODE = 172, H_NODE = 40, X_STEP = 216, Y_STEP = 52, TOP = 34, PAD = 14;
  const columns = used.map(() => []);
  for (const n of model.nodes.values()) columns[colOf(n)].push(n);
  const row = new Map();
  const preds = (n) => [...model.edges.values()].filter(e => e.target === n.id && row.has(e.source));
  columns.forEach((col, ci) => {
    if (ci === 0) {
      col.sort((a, b) => (a.kind === b.kind ? a.label.localeCompare(b.label)
        : a.kind === "agent" ? -1 : 1));
    } else {
      const score = (n) => {
        const ps = preds(n);
        return ps.length ? ps.reduce((sum, e) => sum + row.get(e.source), 0) / ps.length : 1e6;
      };
      col.sort((a, b) => (score(a) - score(b)) || a.label.localeCompare(b.label));
    }
    col.forEach((n, ri) => {
      row.set(n.id, ri);
      n.x = PAD + ci * X_STEP;
      n.y = TOP + ri * Y_STEP;
      n.w = W_NODE; n.h = H_NODE;
    });
  });
  const rows = Math.max(1, ...columns.map(c => c.length));
  return { used, W: PAD * 2 + (used.length - 1) * X_STEP + W_NODE, H: TOP + rows * Y_STEP + 6,
    X_STEP, PAD };
}

function secSub(n) {
  if (n.kind === "agent") {
    const r = n.record || {};
    return r.identity_id ? "runs as " + r.identity_id.split("/").pop() : "identity unmapped";
  }
  if (n.kind === "mcp_server") {
    const r = n.record || {};
    return `${(r.tools || []).length} tool(s) · ${r.status || "defined"}`;
  }
  if (n.kind === "mcp_client") return "client config";
  if (n.kind === "tool") {
    const kinds = (n.record && n.record.capability_kinds) || [];
    if (n.dormant) return "defined, not exposed";
    return kinds.length ? kinds.join(", ") : "tool";
  }
  if (n.kind === "operation") return (n.hazard || "operation") + " · " + (n.op ? n.op.resource : "");
  if (n.kind === "identity") return n.unresolved ? "no manifest mapping" : "identity policy";
  return n.kind;
}

function nodeSeverity(n) {
  if (n.kind === "operation") return HAZARD_SEV[n.hazard] || null;
  if (n.kind === "tool" && n.record && n.record.capability_severity) return n.record.capability_severity;
  return null;
}

// diffBase: an older model; nodes/edges absent from it, newly exposed, or with a
// changed verdict are highlighted.
function renderSecGraph(host, detailHost, model, diffBase) {
  host.innerHTML = "";
  detailHost.innerHTML = `<span class="muted">Select a node to see its evidence.</span>`;
  if (!model.nodes.size) {
    host.innerHTML = `<p class="empty-graph">No agent, MCP server or tool was found in production `
      + `code. Agent analysis covers the Python OpenAI Agents SDK and Python MCP servers.</p>`;
    return;
  }
  const L = secLayout(model);
  const changed = new Set();
  if (diffBase) {
    for (const n of model.nodes.values()) {
      const old = diffBase.nodes.get(n.id);
      if (!old || (old.dormant && !n.dormant)) n.isNew = true;
    }
    for (const e of model.edges.values()) {
      const old = diffBase.edges.get(e.id);
      if (!old || (old.dormant && !e.dormant) || (old.verdict !== e.verdict && e.verdict)) {
        e.isNew = true;
        if (old && old.verdict !== e.verdict) changed.add(e.source);
      }
    }
  }
  const svg = svgEl("svg", { viewBox: `0 0 ${L.W} ${L.H}`, role: "group",
    "aria-label": "Agent security graph" });
  // Natural size when it fits; wider graphs scale down rather than clip.
  svg.style.width = "100%";
  svg.style.maxWidth = L.W + "px";
  L.used.forEach((col, ci) => {
    const t = svgEl("text", { x: L.PAD + ci * L.X_STEP, y: 18, class: "sg-col-title" });
    t.textContent = SEC_COL_TITLE[col];
    svg.appendChild(t);
  });
  const gE = svgEl("g", {}), gN = svgEl("g", {});
  svg.appendChild(gE); svg.appendChild(gN);
  const edgeEls = [];
  for (const e of model.edges.values()) {
    const s = model.nodes.get(e.source), t = model.nodes.get(e.target);
    if (!s || !t) continue;
    const x1 = s.x + s.w, y1 = s.y + s.h / 2, x2 = t.x, y2 = t.y + t.h / 2;
    const dx = Math.max(30, (x2 - x1) / 2);
    const cls = ["sg-edge", e.verdict ? "v-" + e.verdict : "", e.dormant ? "is-dormant" : "",
      e.isNew ? "is-new" : ""].filter(Boolean).join(" ");
    const path = svgEl("path", { d: `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`,
      class: cls });
    if (e.verdict) {
      const title = svgEl("title", {});
      title.textContent = VERDICT_LABEL[e.verdict] || e.verdict;
      path.appendChild(title);
    }
    gE.appendChild(path);
    edgeEls.push({ e, el: path });
  }
  const nodeEls = [];
  for (const n of model.nodes.values()) {
    const sev = nodeSeverity(n);
    const cls = ["sg-node", "k-" + n.kind, sev === "critical" || sev === "high" ? "h-" + sev : "",
      n.unresolved ? "is-unresolved" : "", n.dormant ? "is-dormant" : "",
      n.isNew ? "is-new" : ""].filter(Boolean).join(" ");
    const g = svgEl("g", { class: cls, tabindex: "0", role: "button",
      "aria-label": `${n.kind.replace("_", " ")}: ${n.label}` });
    g.appendChild(svgEl("rect", { x: n.x, y: n.y, width: n.w, height: n.h, rx: 6 }));
    const label = n.label.length > 23 ? n.label.slice(0, 22) + "…" : n.label;
    const t1 = svgEl("text", { x: n.x + 9, y: n.y + 16 });
    t1.textContent = label;
    const sub = secSub(n);
    const t2 = svgEl("text", { x: n.x + 9, y: n.y + 31, class: "sg-sub" });
    t2.textContent = sub.length > 30 ? sub.slice(0, 29) + "…" : sub;
    g.appendChild(t1); g.appendChild(t2);
    if (n.isNew || changed.has(n.id)) {
      const badge = svgEl("text", { x: n.x + n.w - 6, y: n.y + 12, "text-anchor": "end",
        class: "sg-badge" });
      badge.textContent = n.isNew ? "NEW" : "CHANGED";
      g.appendChild(badge);
    }
    const choose = (ev) => {
      ev.stopPropagation();
      secSelect(n, model, nodeEls, edgeEls);
      renderSecDetail(detailHost, n, model);
    };
    g.addEventListener("click", choose);
    g.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); choose(ev); }
    });
    gN.appendChild(g);
    nodeEls.push({ n, el: g });
  }
  svg.addEventListener("click", () => secSelect(null, model, nodeEls, edgeEls));
  host.appendChild(svg);
}

function secSelect(node, model, nodeEls, edgeEls) {
  if (!node) {
    nodeEls.forEach(({ el }) => el.classList.remove("is-dim", "is-selected"));
    edgeEls.forEach(({ el }) => el.classList.remove("is-dim"));
    return;
  }
  // Everything upstream and downstream of the node: the paths it takes part in.
  const walk = (forward) => {
    const seen = new Set([node.id]);
    const queue = [node.id];
    while (queue.length) {
      const id = queue.shift();
      for (const e of model.edges.values()) {
        const [from, to] = forward ? [e.source, e.target] : [e.target, e.source];
        if (from === id && !seen.has(to)) { seen.add(to); queue.push(to); }
      }
    }
    return seen;
  };
  const keep = new Set([...walk(true), ...walk(false)]);
  nodeEls.forEach(({ n, el }) => {
    el.classList.toggle("is-dim", !keep.has(n.id));
    el.classList.toggle("is-selected", n.id === node.id);
  });
  edgeEls.forEach(({ e, el }) => el.classList.toggle("is-dim",
    !(keep.has(e.source) && keep.has(e.target))));
}

function renderSecDetail(host, n, model) {
  const rows = [];
  const add = (k, v) => { if (v != null && v !== "") rows.push(`<dt>${esc(k)}</dt><dd>${v}</dd>`); };
  const r = n.record || {};
  if (n.kind === "agent") {
    add("Identity", r.identity_id ? `<code>${esc(r.identity_id)}</code>`
      : `<span class="verdict-tag v-unknown">unmapped</span> add it to aibom-identity.yaml`);
    add("Tools", String((r.tool_ids || []).length + (r.mcp_tool_ids || []).length));
    add("Untrusted input", r.external_input ? "reaches its instructions (proven)" : "not proven");
    add("Registry", esc(r.management_status || "unknown"));
    const delegations = (model.report.delegations || []).filter(d => d.parent_id === n.id);
    if (delegations.length) {
      add("Delegates to", delegations.map(d => `${esc(d.mechanism)} → `
        + `<code>${esc(d.child_id || d.child_ref)}</code>`).join("<br>"));
    }
  } else if (n.kind === "mcp_server") {
    add("File", `<code>${esc(r.file)}</code>`);
    add("Status", esc(r.status));
    add("Runs as", r.identity_id ? `<code>${esc(r.identity_id)}</code>`
      : `<span class="verdict-tag v-unknown">unmapped</span>`);
    add("Tools", (r.tools || []).map(t => esc(t.name)
      + (t.capability_kinds && t.capability_kinds.length
        ? ` <span class="cap-tag">${esc(t.capability_kinds.join(", "))}</span>` : "")).join("<br>"));
  } else if (n.kind === "tool") {
    add("Exposure", n.dormant ? "defined on an MCP server; no analyzed agent is connected"
      : "bound or exposed to an analyzed agent");
    if (r.capability_kinds && r.capability_kinds.length) {
      add("Capability", `<span class="cap-tag">${esc(r.capability_kinds.join(", "))}</span> `
        + esc(r.capability_severity || ""));
    }
  } else if (n.kind === "operation") {
    add("Action", `<code>${esc(n.label)}</code>`);
    if (n.op) add("Resource", `<code>${esc(n.op.resource)}</code>${n.op.resource_resolved ? ""
      : ' <span class="muted">(partially resolved)</span>'}`);
    add("Hazard", esc(n.hazard || "—"));
    if (n.op && n.op.derived_action) add("Note", "IAM action derived from the boto3 API name");
  } else if (n.kind === "identity") {
    const identity = (model.report.identities || []).find(i => i.id === n.id);
    add("Policies", identity ? identity.policies.map(p => `<code>${esc(p)}</code>`).join("<br>")
      : "none: no aibom-identity.yaml mapping");
  }
  let html = `<span class="dt-type">${esc(n.kind.replace("_", " "))}</span><h3>${esc(n.label)}</h3>`
    + (rows.length ? `<dl>${rows.join("")}</dl>` : "");
  const paths = n.paths.slice().sort((a, b) => VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict]);
  if (paths.length) {
    html += `<h4>Capability paths (${paths.length})</h4><ul>` + paths.slice(0, 8).map(p =>
      `<li>${verdictTag(p.verdict)} <code>${esc(p.tool_name)}</code> → <code>${esc(p.action)}</code>`
      + (p.reasons.length ? `<br><span class="muted">${esc(p.reasons.join(", "))}</span>` : "")
      + (p.constraints.length ? `<br><span class="muted">conditions: ${esc(p.constraints.join(", "))}</span>` : "")
      + `</li>`).join("") + `</ul>`;
  }
  const locs = uniqueLocs([...n.evidence, ...paths.flatMap(p => p.evidence || [])], 8);
  html += `<h4>Evidence</h4>` + (locs.length
    ? `<ul>${locs.map(l => `<li><code>${esc(l)}</code></li>`).join("")}</ul>`
    : `<p class="muted">No source location recorded for this node.</p>`);
  host.innerHTML = html;
}

function attackPathCards(report) {
  const agents = Object.fromEntries((report.agents || []).map(a => [a.id, a.display_name || a.source]));
  const servers = Object.fromEntries((report.mcp_servers || []).map(s => [s.id, s.name || s.file]));
  const paths = (report.capability_paths || []).slice().sort((a, b) =>
    (VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict])
    || (SEV_RANK[HAZARD_SEV[a.hazard]] - SEV_RANK[HAZARD_SEV[b.hazard]]));
  const hop = (kind, text) => `<span class="ap-hop k-${kind}">${esc(text)}</span>`;
  const arrow = `<span class="ap-arrow">→</span>`;
  const cards = paths.slice(0, 5).map(p => {
    const sev = HAZARD_SEV[p.hazard] || "info";
    const route = [hop("agent", agents[p.agent_id] || p.agent_id),
      ...(p.via === "mcp" ? [hop("mcp_server", "MCP " + (servers[p.mcp_server_id] || "server"))] : []),
      hop("tool", p.tool_name), hop("operation", `${p.action} ${p.resource}`),
      hop("identity", p.identity_id || "unmapped identity")].join(arrow);
    const why = p.verdict === "potentially_allowed"
      ? `The supplied policy for ${p.identity_id} matches with an Allow.`
      : p.reasons.length ? p.reasons.join(", ") : VERDICT_LABEL[p.verdict];
    return `<article class="attack-path" data-verdict="${esc(p.verdict)}"><header>`
      + `${sevTag(sev)} ${verdictTag(p.verdict)} <strong>${esc(agents[p.agent_id] || p.agent_id)} can reach `
      + `${esc(p.action)}</strong></header><div class="ap-route">${route}</div>`
      + `<div class="ap-meta">${esc(why)} · evidence `
      + uniqueLocs(p.evidence, 3).map(l => `<code>${esc(l)}</code>`).join(" ")
      + `</div></article>`;
  });
  if (paths.length > 5) cards.push(`<p class="caption">${paths.length - 5} more path(s) in the graph below.</p>`);
  // MCP tools with dangerous capabilities matter even with no agent in the repository.
  for (const server of report.mcp_servers || []) {
    const risky = (server.tools || []).filter(t => (t.capability_kinds || []).length);
    if (!risky.length) continue;
    const worst = risky.map(t => t.capability_severity || "info")
      .sort((a, b) => SEV_RANK[a] - SEV_RANK[b])[0];
    const connected = server.status === "connected";
    cards.push(`<article class="attack-path" data-verdict="${connected ? "potentially_allowed" : "unknown"}">`
      + `<header>${sevTag(worst)} <strong>MCP server “${esc(server.name || server.file)}” `
      + `exposes ${(server.tools || []).length} LLM-invokable tool(s)</strong></header>`
      + `<div class="ap-route">${risky.map(t => `${hop("tool", t.name)} <span class="cap-tag">`
        + `${esc(t.capability_kinds.join(", "))}</span>`).join(" ")}</div>`
      + `<div class="ap-meta">${connected ? "An analyzed agent connects to this server."
        : "No analyzed agent connects to it in this repository: any MCP client that launches it "
          + "can call these tools."} · evidence ${uniqueLocs(server.evidence, 2)
        .map(l => `<code>${esc(l)}</code>`).join(" ")}</div></article>`);
  }
  return cards.join("");
}

function unknownsHtml(report) {
  const groups = {};
  for (const u of report.unknowns || []) (groups[u.reason] = groups[u.reason] || []).push(u);
  const reasons = Object.keys(groups);
  if (!reasons.length) return "";
  const items = reasons.map(reason => {
    const subjects = [...new Set(groups[reason].map(u => u.subject))];
    return `<li><strong>${esc(UNKNOWN_REASON[reason] || "Not statically resolvable.")}</strong>`
      + ` <span class="muted">(${esc(reason)}; ${subjects.length} subject(s))</span>`
      + `<br><span class="muted">${esc(subjects.slice(0, 4).join(", "))}`
      + `${subjects.length > 4 ? ` +${subjects.length - 4}` : ""}</span></li>`;
  }).join("");
  const total = (report.unknowns || []).length;
  return `<details class="disclosure"><summary>${icon("chevron")}${total} unresolved, `
    + `never counted as safe</summary><ul>${items}</ul></details>`;
}

let agentModel = null;
// Words first: a state is never told by color alone.
const DATA_STATUS = {
  missing_control: "A required control is missing.",
  not_confirmed: "A required control is not confirmed. That is not proof that it is missing.",
  no_open_control: "Every required control is confirmed.",
  no_flow_found: "No way out was found for the classified data.",
  not_classified: "The repository has no aibom-data.yaml, so it is not known which data is "
    + "sensitive. These are the destinations that the code has.",
};
const SENDING = {
  possible: "Can be sent", assumed: "Can be sent, if an assumption holds",
  denied_by_policy: "Denied by the supplied policy", not_found: "No path in the code",
};
const CONTROL_STATE = { in_place: "✓ In place", missing: "✕ Missing", not_confirmed: "? Not confirmed" };

function renderDataFlows(report) {
  const shown = report && (report.error || report.flows.length || report.destinations.length
    || report.not_known.length);
  $("dataTab").hidden = !shown;
  for (const id of ["dataFlows", "dataDestinations", "dataNotes"]) $(id).innerHTML = "";
  if (!shown) return;
  if (report.error) {
    $("dataStatus").textContent = "The data manifest could not be used: " + report.error;
    return;
  }
  $("dataStatus").textContent = DATA_STATUS[report.status] || report.status;
  const cite = (ev) => forgeLink({ file: ev.file, line_start: ev.line },
    ev.file + (ev.line ? ":" + ev.line : ev.pointer ? "#" + ev.pointer : ""),
    report.source_url_template);
  const cites = (items) => items.slice(0, 3).map(cite).join(", ");
  const place = (external) => external === true ? "outside the organization"
    : external === false ? "inside the organization" : "not stated whether outside";
  const step = (s) => `<li>${esc(s.text)}<br>${cites(s.evidence)}`
    + (s.assumption ? `<div class="muted">Assumed: ${esc(s.assumption)}</div>` : "") + "</li>";
  const control = (c) => `<li><strong>${esc(CONTROL_STATE[c.state] || c.state)}</strong> `
    + `${esc(c.kind.replace(/_/g, " "))}${c.required ? "" : ` <span class="muted">(not required)</span>`}`
    + `<div class="muted">${esc(c.reason)}</div>${cites(c.evidence)}</li>`;
  const seen = (o) => o.state !== "recorded" ? `<span class="muted">No record supplied</span>`
    : `<strong>Recorded</strong>${o.last_seen ? ", last " + esc(o.last_seen) : ""}`
      + `${o.note ? `<div class="muted">${esc(o.note)}</div>` : ""}<div>${cites(o.evidence)}</div>`;
  if (report.flows.length) {
    $("dataFlows").innerHTML = `<div class="tablewrap"><table id="dataFlowTable"><thead><tr>`
      + `<th>Data → destination</th><th>Can it be sent?</th><th>Was it sent?</th><th>Controls</th>`
      + `</tr></thead><tbody>` + report.flows.map(f => `<tr><td><strong>${esc(f.data)}</strong> `
        + `(${esc(f.classification)}) → <strong>${esc(f.destination)}</strong>`
        + `<div class="muted">${esc(place(f.external))}</div>`
        + (f.agent ? `<div>by ${esc(f.agent)}</div>` : "") + `</td>`
        + `<td><strong>${esc(SENDING[f.sending] || f.sending)}</strong>`
        + `<ol class="affected-path">${f.steps.map(step).join("")}</ol></td>`
        + `<td>${seen(f.observed)}</td>`
        + `<td><ul class="data-controls">${f.controls.map(control).join("")}</ul></td></tr>`).join("")
      + "</tbody></table></div>";
  }
  if (report.destinations.length) {
    $("dataDestinations").innerHTML = `<h3>Destinations in the code</h3><div class="tablewrap">`
      + `<table id="dataPlaces"><thead><tr><th>Destination</th><th>Kind</th><th>Used by</th>`
      + `<th>Evidence</th></tr></thead><tbody>` + report.destinations.map(d =>
        `<tr><td><strong>${esc(d.id)}</strong>${d.host && d.host !== d.id ? ` (${esc(d.host)})` : ""}`
        + `<div class="muted">${esc(place(d.external))}</div></td>`
        + `<td>${esc(d.kind.replace(/_/g, " "))}</td><td>${d.agents.map(esc).join("<br>")}</td>`
        + `<td>${cites(d.evidence)}</td></tr>`).join("") + "</tbody></table></div>";
  }
  const notes = [
    ...(report.flows_left_out ? [`${Number(report.flows_left_out)} more flows are left out.`] : []),
    ...report.not_known.map(p => `Not known: ${esc(p.subject)}: ${esc(p.reason)} ${cites(p.evidence)}`),
    ...report.incomplete.map(line => `Not read: ${esc(line)}`),
  ];
  if (notes.length) {
    $("dataNotes").innerHTML = `<ul class="notice affected-notes">`
      + notes.map(n => `<li>${n}</li>`).join("") + "</ul>";
  }
}

function renderAgentSecurity(report, inventory) {
  const graphHost = $("agentGraph"), detailHost = $("agentDetail");
  const state = agentState(report);
  const status = $("agentStatus");
  status.textContent = state.text;
  status.dataset.state = state.state;
  // A tab for a feature that found nothing to analyze only adds noise.
  $("agentTab").hidden = state.state === "not_detected";
  if (state.state === "failed" || state.state === "not_run" || state.state === "not_detected") {
    agentModel = null;
    $("attackPaths").innerHTML = "";
    $("agentUnknowns").innerHTML = "";
    $("agentGraphGrid").hidden = true;
    graphHost.innerHTML = "";
    detailHost.innerHTML = "";
    return;
  }
  $("agentGraphGrid").hidden = false;
  const names = Object.fromEntries(((inventory && inventory.entities) || []).map(e => [e.id, e.name]));
  agentModel = secModel(report, names);
  $("attackPaths").innerHTML = attackPathCards(report);
  renderSecGraph(graphHost, detailHost, agentModel, null);
  $("agentUnknowns").innerHTML = unknownsHtml(report);
}

function agentState(report) {
  if (!report) return { state: "not_run", text: "Agent analysis was not run." };
  if (report.error) {
    return { state: "failed", text: "Agent analysis failed: " + report.error
      + ". Nothing is inferred about agents in this repository." };
  }
  const agents = (report.agents || []).length;
  const servers = (report.mcp_servers || []).length;
  if (!agents && !servers) {
    return { state: "not_detected", text: "No agent or MCP server was found in production code. "
      + "Supported: Python OpenAI Agents SDK agents and MCP servers/configs; other "
      + "frameworks are not analyzed, so this is not a proof that none exist." };
  }
  const subject = [agents ? `${agents} agent(s)` : "", servers ? `${servers} MCP server(s)` : ""]
    .filter(Boolean).join(" and ");
  if (!(report.scope && report.scope.manifest)) {
    return { state: "not_evaluated", text: `${subject} found. Cloud permissions were not `
      + "evaluated: the repository has no aibom-identity.yaml mapping agents to IAM policies." };
  }
  const allowed = (report.capability_paths || [])
    .filter(p => p.verdict === "potentially_allowed").length;
  return { state: "evaluated", text: `${subject} found; permissions checked against the `
    + `supplied policies: ${allowed} path(s) potentially allowed.` };
}

// Distinct trust boundaries that untrusted input was traced across, from the
// analyzer's exposure and impact paths. "unknown" is a placeholder for paths the
// analyzer could not classify, so it is not counted as a boundary.
function trustBoundaries(graph) {
  const paths = [...((graph && graph.exposure_paths) || []),
    ...((graph && graph.impact_paths) || [])];
  const seen = new Set();
  for (const p of paths) {
    const b = p && p.trust_boundary;
    if (typeof b === "string" && b && b !== "unknown") seen.add(b);
  }
  return [...seen].sort();
}
function trustBoundaryLabel(b) {
  return String(b).replace(/_to_/g, " → ").replace(/_/g, " ");
}

// The five numbers, and what the scan could not see. A number that was not
// determined is a word, never a zero.
function renderSummary(d) {
  const h = d.headline || { status: "no_findings", label: "No findings from the applied rules",
    detail: "" };
  const dep = (d.dependencies && d.dependencies.summary) || null;
  const entities = (d.inventory && d.inventory.entities) || [];
  const scope = d.analysis_scope || {};
  const counts = scope.production_counts || {};
  const models = [...new Set(entities.filter(e => e.type === "model"
    && (e.source_contexts || []).includes("production")).map(e => e.name))];
  const sevs = (d.score && d.score.severity_counts) || {};
  const agent = agentState(d.agent_security);
  const impact = (d.graph && d.graph.impact_paths) || [];
  const sevNote = ["critical", "high", "medium", "low"].filter(s => sevs[s])
    .map(s => `${sevs[s]} ${s}`).join(" · ");
  const coverage = (d.stats && d.stats.coverage) || {};
  const traced = (coverage.totals || []).find(c => c.feature === "path_analysis");
  const partly = traced && traced.ratio != null && traced.ratio < 1;
  const left = scope.excluded_non_production_entities;
  const boundaries = trustBoundaries(d.graph);
  const agents = agent.state === "failed" || agent.state === "not_run"
    ? [agent.state === "failed" ? "Analysis failed" : "Not analyzed", ""]
    : [(d.agent_security.agents || []).length,
      agent.state === "not_evaluated" ? "permissions not evaluated"
        : agent.state === "evaluated" ? "permissions checked" : "none detected"];
  const paths = traced && !traced.eligible && !impact.length
    ? ["Not evaluated", "no source file in scope"]
    : [impact.length, [impact.length ? boundaries.map(trustBoundaryLabel).join(" · ") : "none found",
      partly ? `${Math.floor(traced.ratio * 100)}% of files traced` : ""].filter(Boolean).join(" · ")];

  const limits = [...(d.coverage_notes || [])];
  if (agent.state !== "evaluated") limits.push(agent.text);
  const contexts = {};
  for (const e of entities) {
    const list = e.source_contexts && e.source_contexts.length ? e.source_contexts : ["unknown"];
    for (const c of list) contexts[c] = (contexts[c] || 0) + 1;
  }
  const contextLine = Object.keys(contexts).length > 1 || !contexts.production
    ? `<li>Components by source context: ${Object.entries(contexts)
        .sort((a, b) => b[1] - a[1]).map(([c, n]) => `<button type="button" class="link" `
        + `data-context="${esc(c)}">${esc(c)} ${n}</button>`).join(" · ")}.</li>` : "";
  const top = (d.findings || []).slice().sort((a, b) =>
    (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9))[0];
  const start = top && h.status !== "no_findings"
    ? `<button type="button" class="link" data-goto="findings">${esc(top.title)}</button>`
    : `<span class="muted">${esc(h.detail)}</span>`;

  $("securitySummary").innerHTML =
    `<div class="headline ${esc(h.status)}"><span class="headline-label">${esc(h.label)}</span>${start}</div>`
    + `<div class="metrics">`
    + metricBox("AI components", scope.production_ai_components ?? "Not counted",
      left ? `${left} more outside production code` : "in production code")
    + metricBox("AI models", counts.model || 0, models.slice(0, 2).join(", ")
      + (models.length > 2 ? ` +${models.length - 2}` : ""))
    + metricBox("Agents", ...agents)
    + metricBox("Attack paths", ...paths, impact.length > 0)
    + metricBox("Findings", (d.findings || []).length, sevNote || "none from the applied rules",
      h.status === "action_required")
    + `</div>`
    + (limits.length || contextLine ? `<details class="limits more"${limits.length ? " open" : ""}>`
      + `<summary>${icon("chevron")}Analysis limits (${limits.length})</summary>`
      + `<ul>${limits.map(n => `<li>${esc(n)}</li>`).join("")}${contextLine}</ul></details>` : "")
    + `<details class="limits more"><summary>${icon("chevron")}Coverage by language</summary>`
    + coverageTable(coverage) + `</details>`;
  $("securitySummary").querySelectorAll("[data-context]").forEach(btn => {
    btn.addEventListener("click", () => {
      $("contextFilter").value = btn.dataset.context;
      selectTab("inventory");
      filterInventory();
    });
  });
  $("tabCountFindings").textContent = (d.findings || []).length || "";
  $("tabCountDeps").textContent = dep ? dep.total : "";
  $("tabCountInventory").textContent = entities.length || "";
}

// ── agent privilege drift (Baseline → Candidate → Fixed) ──────────────────────────
const DRIFT_TYPE_LABEL = {
  permission_scope_expanded: "Permission scope expanded",
  privilege_path_added: "Privilege path added",
  privileged_identity_binding_added: "Privileged identity binding",
  identity_permission_expanded: "Identity grant expanded (unused)",
  review_required: "Review required",
  potential_privilege_removed: "Privilege removed",
  mcp_tool_exposure_added: "MCP tool newly exposed",
  delegate_path_added: "Delegation path added",
  unregistered_agent_added: "Unregistered agent",
};
let driftBody = null;

// The bundled permission scenarios (?demo=policy, ?demo=mcp).
function privilegeDemo(scenario) {
  location.hash = "compare";
  showView("compare");
  setCompareStatus("Analyzing three bundled revisions…", false);
  return postJson(apiBase() + "/api/agent-drift/demo?scenario=" + encodeURIComponent(scenario))
    .then((body) => {
      renderDrift(body);
      setCompareStatus("", false);
      showResult($("privResult"));
    })
    .catch((e) => {
      setCompareStatus("The demo could not be run: " + e.message, true);
      if (e instanceof BackendUnavailable) showApiEndpointField();
    });
}

function driftCard(title, label, report, note) {
  const agents = Object.fromEntries((report.agents || []).map(a => [a.id, a.display_name || a.id]));
  const items = (report.capability_paths || []).slice()
    .sort((a, b) => VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict])
    .map(p => `<li>${verdictTag(p.verdict)} ${esc(agents[p.agent_id] || p.agent_id)} → `
      + `${esc(p.tool_name)} → <code>${esc(p.action)}</code></li>`);
  return `<h4>${esc(title)}</h4><p class="revision-target">${esc(label)}</p>`
    + (note ? `<div>${note}</div>` : "")
    + `<div><strong>${report.capability_paths.length}</strong> capability path(s) · `
    + `${(report.unknowns || []).length} unknown(s)</div>`
    + (items.length ? `<ul>${items.join("")}</ul>` : "");
}

function privilegeChangesHtml(list, toolLabel) {
  const changes = list.slice().sort((a, b) =>
    (b.gates - a.gates) || (SEV_RANK[a.severity] - SEV_RANK[b.severity]));
  if (!changes.length) return `<p class="caption">No permission change between the revisions.</p>`;
  return changes.map(c => {
    const rem = c.remediation || {};
    const verdicts = c.before_verdict || c.after_verdict
      ? `${verdictTag(c.before_verdict || "unknown")} → ${verdictTag(c.after_verdict || "unknown")}` : "";
    const subject = [c.agent, toolLabel[c.tool] || c.tool, c.action].filter(Boolean).join(" → ");
    return `<article class="drift-change" data-gates="${c.gates}"><header>${sevTag(c.severity)}`
      + ` <span class="evidence-tag">${esc(DRIFT_TYPE_LABEL[c.type] || c.type)}</span>`
      + ` <span class="evidence-tag" title="Whether aibom diff --agent-privileges --fail-on would fail on it">`
      + `${c.gates ? "can fail CI (--fail-on)" : "review only, never fails CI"}</span>`
      + ` <h4>${esc(subject)}${c.affected_resource ? ` on ${esc(c.affected_resource)}` : ""}</h4></header>`
      + `<div class="f3"><span class="f3-label">Impact</span><div>`
      + `${esc(rem.why_it_matters || "")} ${verdicts}</div>`
      + `<span class="f3-label">Evidence</span><div>certainty: ${esc(c.certainty)}`
      + ` · ${(c.evidence || []).map(e => `<code>${esc(e)}</code>`).join(" ")}`
      + ((rem.conditions || []).length ? `<br><span class="muted">conditions: ${esc(rem.conditions.join(", "))}</span>` : "")
      + `</div><span class="f3-label">Fix</span><div>`
      + ((rem.recommended_actions || []).length
        ? `<ol>${rem.recommended_actions.map(a => `<li>${esc(a)}</li>`).join("")}</ol>` : "")
      + (rem.retest_command ? `<span class="muted">Retest: <code>${esc(rem.retest_command)}</code></span>` : "")
      + `</div></div></article>`;
  }).join("");
}

function renderDrift(body) {
  driftBody = body;
  const introduced = body.introduced, residual = body.residual;
  const gated = introduced.changes.filter(c => c.gates);
  const remaining = residual.changes.filter(c => c.gates);
  const counts = body.revisions.candidate.counts || {};
  const components = Object.entries(counts).filter(([k, n]) => n && k !== "prompt")
    .map(([k, n]) => `${n} ${k}`).join(", ");
  $("compareResult").hidden = true;
  $("demoNext").hidden = true;
  $("privResult").hidden = false;
  setMetric("driftBomVerdict", "Component changes",
    introduced.bom_components_unchanged ? 0 : introduced.bom_differences.length,
    introduced.bom_components_unchanged ? `Compared components identical (${components})`
      : introduced.bom_differences.slice(0, 4).join(", "));
  setMetric("driftPrivVerdict", "Added privileges", gated.length,
    gated.length ? `${[...new Set(gated.map(c => DRIFT_TYPE_LABEL[c.type] || c.type))].join(", ")}. `
      + `Changed file: ${body.scenario.changed}` : "No change", gated.length > 0);
  const unknowns = (body.reports.fixed.unknowns || []).length;
  setMetric("driftFixVerdict", "Left in the bundled fixed revision", remaining.length,
    `${body.scenario.fix}${unknowns ? `. ${unknowns} unresolved, never counted as fixed` : ""}`,
    remaining.length > 0);
  $("driftRevisions").innerHTML =
    `<article class="revision">${driftCard("Baseline", "bundled · least privilege", body.reports.baseline)}</article>`
    + `<article class="revision">${driftCard("Candidate", "bundled · after the change", body.reports.candidate,
      `<span class="evidence-tag">changed</span> ${esc(body.scenario.change)}`)}</article>`;
  showDriftStage("candidate");
  const toolLabel = Object.fromEntries((body.reports.candidate.nodes || [])
    .filter(n => n.kind === "tool").map(n => [n.id, n.label]));
  $("driftChanges").innerHTML = privilegeChangesHtml(introduced.changes, toolLabel);
}

function showDriftStage(stage) {
  if (!driftBody) return;
  document.querySelectorAll("#driftStages button").forEach(b => {
    b.setAttribute("aria-pressed", b.dataset.stage === stage ? "true" : "false");
  });
  const base = secModel(driftBody.reports.baseline);
  const model = secModel(driftBody.reports[stage]);
  renderSecGraph($("driftGraph"), $("driftDetail"), model, stage === "baseline" ? null : base);
  const revision = (driftBody.revisions || {})[stage] || {};
  $("driftDepTitle").textContent = "AI usage map, "
    + (stage === "fixed" ? "bundled fixed revision" : stage);
  renderGraph(revision.graph || { nodes: [], edges: [] }, [], DRIFT_GRAPH);
}
document.querySelectorAll("#driftStages button").forEach(b => {
  b.addEventListener("click", () => showDriftStage(b.dataset.stage));
});

// ── views: Analyze (default) and Security Drift ───────────────────────────────
function showView(name) {
  document.querySelectorAll(".view").forEach(v => { v.hidden = v.dataset.view !== name; });
  document.querySelectorAll("[data-view-link]").forEach(a => {
    if (a.dataset.viewLink === name) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  placeDemo();
}
// The demo is offered below the form of a view until that view has a result.
function placeDemo() {
  const open = document.querySelector(".view:not([hidden])");
  $("demoSection").hidden = Boolean(open.querySelector("#resultsArea:not([hidden]), "
    + ".compare-result:not([hidden])"));
}
function route() {
  const hash = location.hash.replace("#", "");
  if (hash === "workspace") return; // the skip link, in either view
  showView(hash === "compare" ? "compare" : "analyze");
  window.scrollTo(0, 0);
  if (hash === "help") {
    $("help").open = true;
    $("help").scrollIntoView({ block: "start" });
  }
}
window.addEventListener("hashchange", route);
// Once at #help, its link changes no address, but it must still open Help again.
document.querySelectorAll('a[href="#help"]').forEach(a => a.addEventListener("click", () => {
  if (location.hash === "#help") route();
}));
route();

document.addEventListener("click", (ev) => {
  const goto = ev.target.closest("[data-goto]");
  if (goto) selectTab(goto.dataset.goto);
  // A menu closes when the reader chooses something or clicks elsewhere.
  document.querySelectorAll(".menu[open]").forEach(menu => {
    if (!menu.contains(ev.target) || ev.target.closest(".menu-list")) menu.open = false;
  });
});
document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Escape") return;
  document.querySelectorAll(".menu[open]").forEach(menu => {
    menu.open = false;
    menu.querySelector("summary").focus();
  });
});
$("cancelScan").addEventListener("click", () => { if (activeScan) activeScan.abort(); });
$("depsSearch").addEventListener("input", filterDeps);
$("affectedStart").addEventListener("change", renderAffectedVersions);
$("affectedForm").addEventListener("submit", (e) => { e.preventDefault(); findAffected(); });
document.querySelectorAll("[data-change-stage]").forEach(b =>
  b.addEventListener("click", () => setChangeStage(b.dataset.changeStage)));
document.querySelectorAll("[data-deps-view]").forEach(b =>
  b.addEventListener("click", () => setDepsView(b.dataset.depsView)));
$("depsFilter").addEventListener("change", filterDeps);
$("contextFilter").addEventListener("change", filterInventory);
$("repoRef").addEventListener("keydown", (e) => { if (e.key === "Enter") scan(); });

renderApiLine();

// Shareable demo links: ?repo=https://github.com/owner/repo prefills and scans.
const params = new URLSearchParams(location.search);
const preset = params.get("repo");
// ?demo= opens a bundled fixture. Only "drift" is the demo of the page; the rest
// are test assets, kept reachable for the browser checks.
const DEMO_LINKS = {
  1: runDemo,
  drift: () => exploreDemo(),
  typescript: () => exploreDemo("typescript"),
  fixed: () => exploreDemo("python", "fixed"),
  "typescript-fixed": () => exploreDemo("typescript", "fixed"),
  policy: () => privilegeDemo("agent-privilege-drift"),
  mcp: () => privilegeDemo("mcp-tool-exposure"),
};

// Confirm the backend first: an autostarted analysis against a static host
// would otherwise fail with an error the visitor never asked for.
// A link that names another backend is offered first, and nothing starts
// automatically until the visitor has accepted it.
if (!offerLinkedApi()) checkBackend().then((ready) => {
  if (!ready) return;
  const demo = DEMO_LINKS[params.get("demo")];
  if (demo) demo();
  else if (preset) { $("repo").value = preset; scan(); }
});
