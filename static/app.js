/* CISA KEV dashboard — vanilla JS, no dependencies. */
"use strict";

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

const numFmt = new Intl.NumberFormat("en-US");
const dateFmt = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "numeric",
  year: "numeric",
  timeZone: "UTC",
});
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

const CWE_NAMES = {
  "CWE-20": "Improper Input Validation",
  "CWE-22": "Path Traversal",
  "CWE-59": "Link Following",
  "CWE-74": "Injection",
  "CWE-77": "Command Injection",
  "CWE-78": "OS Command Injection",
  "CWE-79": "Cross-site Scripting",
  "CWE-89": "SQL Injection",
  "CWE-94": "Code Injection",
  "CWE-116": "Improper Encoding or Escaping",
  "CWE-119": "Memory Buffer Bounds",
  "CWE-120": "Buffer Copy without Size Check",
  "CWE-121": "Stack-based Buffer Overflow",
  "CWE-125": "Out-of-bounds Read",
  "CWE-190": "Integer Overflow or Wraparound",
  "CWE-200": "Sensitive Information Exposure",
  "CWE-269": "Improper Privilege Management",
  "CWE-284": "Improper Access Control",
  "CWE-287": "Improper Authentication",
  "CWE-306": "Missing Authentication",
  "CWE-352": "Cross-site Request Forgery",
  "CWE-400": "Uncontrolled Resource Consumption",
  "CWE-416": "Use After Free",
  "CWE-427": "Uncontrolled Search Path",
  "CWE-434": "Unrestricted File Upload",
  "CWE-476": "NULL Pointer Dereference",
  "CWE-502": "Deserialization of Untrusted Data",
  "CWE-522": "Insufficiently Protected Credentials",
  "CWE-552": "Files Accessible to External Parties",
  "CWE-611": "XML External Entity",
  "CWE-732": "Incorrect Permission Assignment",
  "CWE-770": "Resource Allocation without Limits",
  "CWE-787": "Out-of-bounds Write",
  "CWE-798": "Hard-coded Credentials",
  "CWE-843": "Type Confusion",
  "CWE-862": "Missing Authorization",
  "CWE-863": "Incorrect Authorization",
  "CWE-918": "Server-side Request Forgery",
  "CWE-1321": "Prototype Pollution",
};

const state = {
  records: [],
  view: [],
  meta: null,
  filters: { q: "", vendor: "", cwe: "", year: "", ransom: "", triage: "", from: "", to: "" },
  sort: { key: "dateAdded", dir: "desc" },
  page: 1,
  pageSize: 25,
  mode: "monthly",
  expanded: new Set(),
  ready: false,
};

const els = {};

/* ------------------------------------------------------------------ */
/* Utilities                                                          */
/* ------------------------------------------------------------------ */
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[ch]);
}

function fmtNum(n) {
  return numFmt.format(Number(n) || 0);
}

function dateTs(value) {
  if (!value || typeof value !== "string") return 0;
  const ts = Date.parse(value.slice(0, 10) + "T00:00:00Z");
  return Number.isNaN(ts) ? 0 : ts;
}

function fmtDate(value) {
  const ts = dateTs(value);
  return ts ? dateFmt.format(new Date(ts)) : "—";
}

function startOfToday() {
  const now = new Date();
  return Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
}

function relTime(iso) {
  if (!iso) return "—";
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return "—";
  const diff = then - Date.now();
  const abs = Math.abs(diff);
  if (abs < 45_000) return "just now";
  const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
  if (abs < 3_600_000) return rtf.format(Math.round(diff / 60_000), "minute");
  if (abs < 86_400_000) return rtf.format(Math.round(diff / 3_600_000), "hour");
  return rtf.format(Math.round(diff / 86_400_000), "day");
}

function debounce(fn, wait) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), wait);
  };
}

function linkify(text) {
  if (!text) return "—";
  return esc(text).replace(/https?:\/\/[^\s<>"']+/gi, (raw) => {
    const clean = raw.replace(/[.,;:)\]]+$/, "");
    if (!clean) return raw;
    const trailing = raw.slice(clean.length);
    return `<a href="${clean}" target="_blank" rel="noopener noreferrer">${clean}</a>${trailing}`;
  });
}

function emptyBlock(message) {
  return `<div class="chart-empty">${esc(message)}</div>`;
}

/* ------------------------------------------------------------------ */
/* Data preparation                                                   */
/* ------------------------------------------------------------------ */
function prepRecord(raw, index) {
  const cwes = Array.isArray(raw.cwes) ? raw.cwes.filter(Boolean) : [];
  const record = {
    ...raw,
    cwes,
    year: (raw.dateAdded || "").slice(0, 4),
    ts: dateTs(raw.dateAdded),
    dueTs: dateTs(raw.dueDate),
    _order: index,
  };
  record.blob = [
    raw.cveID,
    raw.vendorProject,
    raw.product,
    raw.vulnerabilityName,
    raw.shortDescription,
    raw.requiredAction,
    raw.notes,
    cwes.join(" "),
  ]
    .join(" ")
    .toLowerCase();
  return record;
}

function matches(record, filters, ignore) {
  if (filters.q) {
    const terms = filters.q.toLowerCase().split(/\s+/).filter(Boolean);
    for (const term of terms) {
      if (!record.blob.includes(term)) return false;
    }
  }
  if (ignore !== "vendor" && filters.vendor) {
    const vendor = filters.vendor.trim().toLowerCase();
    if (!record.vendorProject.toLowerCase().includes(vendor)) return false;
  }
  if (ignore !== "cwe" && filters.cwe) {
    const cwe = filters.cwe.trim().toLowerCase();
    if (!record.cwes.some((value) => value.toLowerCase().includes(cwe))) return false;
  }
  if (filters.year && record.year !== filters.year) return false;
  if (filters.ransom && record.knownRansomwareCampaignUse !== filters.ransom) return false;
  if (filters.triage && record.forensicTriage !== filters.triage) return false;
  if (filters.from) {
    const from = dateTs(filters.from);
    if (from && record.ts < from) return false;
  }
  if (filters.to) {
    const to = dateTs(filters.to);
    if (to && record.ts >= to + 86_400_000) return false;
  }
  return true;
}

function compareRecords(a, b) {
  const { key, dir } = state.sort;
  let left;
  let right;
  if (key === "dateAdded") {
    left = a.ts;
    right = b.ts;
  } else if (key === "dueDate") {
    left = a.dueTs;
    right = b.dueTs;
  } else {
    left = String(a[key] || "").toLowerCase();
    right = String(b[key] || "").toLowerCase();
  }
  let result;
  if (typeof left === "number") {
    result = left - right;
  } else {
    result = left.localeCompare(right, undefined, { numeric: true });
  }
  if (result === 0) {
    result = String(a.cveID).localeCompare(String(b.cveID), undefined, { numeric: true });
  }
  return dir === "asc" ? result : -result;
}

function topCounts(records, valueFn, limit) {
  const map = new Map();
  for (const record of records) {
    const value = valueFn(record);
    if (!value) continue;
    let entry = map.get(value);
    if (!entry) {
      entry = { value, count: 0, known: 0 };
      map.set(value, entry);
    }
    entry.count += 1;
    if (record.knownRansomwareCampaignUse === "Known") entry.known += 1;
  }
  return Array.from(map.values())
    .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value))
    .slice(0, limit);
}

function cweCounts(records) {
  const map = new Map();
  for (const record of records) {
    for (const cwe of record.cwes) {
      map.set(cwe, (map.get(cwe) || 0) + 1);
    }
  }
  return Array.from(map.entries())
    .map(([value, count]) => ({ value, count }))
    .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value));
}

/* ------------------------------------------------------------------ */
/* Filters & rendering orchestration                                  */
/* ------------------------------------------------------------------ */
function applyFilters({ resetPage = true } = {}) {
  if (resetPage) state.page = 1;
  state.view = state.records.filter((record) => matches(record, state.filters, null));
  state.view.sort(compareRecords);
  renderAll();
  syncHash();
}

function renderAll() {
  if (!state.ready) return;
  renderKpis();
  renderTimeline();
  renderVendors();
  renderCwes();
  renderRansom();
  renderTable();
  renderFilterSummary();
}

function renderFilterSummary() {
  const active = Object.entries(state.filters).filter(([, value]) => value && value.trim());
  const parts = [`<strong>${fmtNum(state.view.length)}</strong> of ${fmtNum(state.records.length)} vulnerabilities match`];
  if (active.length) {
    parts.push(`${active.length} active filter${active.length === 1 ? "" : "s"}`);
  } else {
    parts.push("no filters applied");
  }
  els.filterSummary.innerHTML = parts.join(" · ");
}

function renderKpis() {
  const view = state.view;
  const total = view.length;
  const known = view.filter((r) => r.knownRansomwareCampaignUse === "Known").length;
  const cutoff = startOfToday() - 30 * 86_400_000;
  const recent = view.filter((r) => r.ts && r.ts >= cutoff && r.ts <= startOfToday() + 86_400_000).length;
  const vendors = new Set(view.map((r) => r.vendorProject).filter(Boolean)).size;
  const pct = total ? ((known / total) * 100).toFixed(1) : "0.0";

  els.kpiTotal.textContent = fmtNum(total);
  els.kpiTotalSub.textContent =
    total === state.records.length
      ? "all catalogued CVEs"
      : `of ${fmtNum(state.records.length)} catalogued CVEs`;

  els.kpiRecent.textContent = fmtNum(recent);
  els.kpiRecentSub.textContent = `since ${fmtDate(new Date(cutoff).toISOString())}`;

  els.kpiRansom.textContent = fmtNum(known);
  els.kpiRansomSub.textContent = `${pct}% of the current view`;

  els.kpiVendors.textContent = fmtNum(vendors);
  els.kpiVendorsSub.textContent = vendors === 1 ? "distinct vendor in view" : "distinct vendors in view";
}

function niceScale(max, tickCount = 4) {
  const rough = Math.max(1, max) / tickCount;
  const power = Math.pow(10, Math.floor(Math.log10(rough)));
  const norm = rough / power;
  let step = norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 2.5 ? 2.5 : norm <= 5 ? 5 : 10;
  step = Math.max(1, step * power);
  return { step, top: Math.ceil(max / step) * step };
}

function monthLabel(key) {
  const [year, month] = key.split("-");
  return `${MONTHS[Number(month) - 1] || month} ${year}`;
}

function shortMonthLabel(key) {
  const [year, month] = key.split("-");
  return `${MONTHS[Number(month) - 1] || month} '${year.slice(2)}`;
}

function timelineBuckets(records) {
  const map = new Map();
  for (const record of records) {
    if (!record.ts) continue;
    const key = state.mode === "yearly" ? record.dateAdded.slice(0, 4) : record.dateAdded.slice(0, 7);
    let bucket = map.get(key);
    if (!bucket) {
      bucket = { key, total: 0, known: 0 };
      map.set(key, bucket);
    }
    bucket.total += 1;
    if (record.knownRansomwareCampaignUse === "Known") bucket.known += 1;
  }
  return map;
}

function timelineKeys(records) {
  const dates = records.map((r) => r.dateAdded).filter(Boolean).sort();
  if (!dates.length) return [];
  const first = dates[0];
  const last = dates[dates.length - 1];
  const keys = [];
  if (state.mode === "yearly") {
    for (let year = Number(first.slice(0, 4)); year <= Number(last.slice(0, 4)); year += 1) {
      keys.push(String(year));
    }
    return keys;
  }
  let year = Number(first.slice(0, 4));
  let month = Number(first.slice(5, 7));
  const endYear = Number(last.slice(0, 4));
  const endMonth = Number(last.slice(5, 7));
  while (year < endYear || (year === endYear && month <= endMonth)) {
    keys.push(`${year}-${String(month).padStart(2, "0")}`);
    month += 1;
    if (month > 12) {
      month = 1;
      year += 1;
    }
  }
  return keys;
}

let timelineWidth = 0;
let resizeFrame = 0;

function renderTimeline() {
  const host = els.timeline;
  if (!state.view.length) {
    host.innerHTML = emptyBlock("No vulnerabilities match the current filters.");
    return;
  }
  const buckets = timelineBuckets(state.view);
  const keys = timelineKeys(state.view);
  if (!keys.length) {
    host.innerHTML = emptyBlock("No dated vulnerabilities in the current view.");
    return;
  }
  const data = keys.map((key) => buckets.get(key) || { key, total: 0, known: 0 });
  const width = Math.max(300, Math.floor(host.clientWidth || 900));
  timelineWidth = width;
  const height = width < 560 ? 232 : 272;
  const margin = { top: 12, right: 8, bottom: 30, left: 38 };
  const plotW = width - margin.left - margin.right;
  const plotH = height - margin.top - margin.bottom;
  const maxTotal = Math.max(1, ...data.map((d) => d.total));
  const { step, top } = niceScale(maxTotal, 4);
  const yFor = (value) => margin.top + plotH - (value / top) * plotH;
  const band = plotW / data.length;
  const barW = Math.max(2, Math.min(36, band * 0.62));
  const tickEvery = Math.max(1, Math.ceil(data.length / (width < 560 ? 5 : 8)));

  const tipFor = (bucket) => {
    const label = bucket.key.length === 7 ? monthLabel(bucket.key) : bucket.key;
    const lines = [`<strong>${esc(label)}</strong>`, `${fmtNum(bucket.total)} added`];
    if (bucket.known) lines.push(`${fmtNum(bucket.known)} known ransomware use`);
    return lines.join("<br>");
  };

  let svg = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="CVEs added per ${state.mode === "yearly" ? "year" : "month"}">`;
  for (let value = 0; value <= top + 0.0001; value += step) {
    const y = yFor(value);
    svg += `<line class="svg-grid" x1="${margin.left}" y1="${y.toFixed(1)}" x2="${width - margin.right}" y2="${y.toFixed(1)}"/>`;
    const label = value >= 1000 ? `${(value / 1000).toFixed(value % 1000 ? 1 : 0)}k` : String(Math.round(value));
    svg += `<text class="svg-axis" x="${margin.left - 7}" y="${(y + 3.5).toFixed(1)}" text-anchor="end">${label}</text>`;
  }

  data.forEach((bucket, index) => {
    const x = margin.left + band * index + (band - barW) / 2;
    const totalH = (bucket.total / top) * plotH;
    const knownH = (bucket.known / top) * plotH;
    const baseY = margin.top + plotH;
    svg += `<g class="svg-bar">`;
    if (bucket.total > 0) {
      const restH = Math.max(0, totalH - knownH);
      svg += `<rect class="svg-bar-rest" x="${x.toFixed(1)}" y="${(baseY - totalH).toFixed(1)}" width="${barW.toFixed(1)}" height="${restH.toFixed(1)}" rx="2"/>`;
      if (bucket.known > 0) {
        svg += `<rect class="svg-bar-known" x="${x.toFixed(1)}" y="${(baseY - knownH).toFixed(1)}" width="${barW.toFixed(1)}" height="${knownH.toFixed(1)}" rx="2"/>`;
      }
    }
    svg += `</g>`;
    if (index % tickEvery === 0 || index === data.length - 1) {
      const label = bucket.key.length === 7 ? shortMonthLabel(bucket.key) : bucket.key;
      svg += `<text class="svg-axis" x="${(margin.left + band * index + band / 2).toFixed(1)}" y="${height - 9}" text-anchor="middle">${esc(label)}</text>`;
    }
  });

  data.forEach((bucket, index) => {
    svg += `<rect class="svg-hover-band" x="${(margin.left + band * index).toFixed(1)}" y="${margin.top}" width="${band.toFixed(1)}" height="${plotH}" data-tip="${esc(tipFor(bucket))}"/>`;
  });
  svg += `</svg>`;
  host.innerHTML = svg;
}

function renderVendors() {
  const records = state.records.filter((record) => matches(record, state.filters, "vendor"));
  const counts = topCounts(records, (record) => record.vendorProject, 10);
  if (!counts.length) {
    els.vendors.innerHTML = emptyBlock("No vendor data for the current filters.");
    return;
  }
  const max = counts[0].count;
  const active = (state.filters.vendor || "").trim().toLowerCase();
  els.vendors.innerHTML = counts
    .map((entry) => {
      const isActive = active && entry.value.toLowerCase() === active;
      const tip = `<strong>${esc(entry.value)}</strong><br>${fmtNum(entry.count)} CVEs${entry.known ? `<br>${fmtNum(entry.known)} known ransomware use` : ""}`;
      return `<button type="button" class="hbar-row${isActive ? " is-active" : ""}" data-value="${esc(entry.value)}" data-tip="${esc(tip)}" aria-pressed="${isActive ? "true" : "false"}">
        <span class="hbar-label" title="${esc(entry.value)}">${esc(entry.value)}</span>
        <span class="hbar-track"><span class="hbar-fill" style="width:${((entry.count / max) * 100).toFixed(2)}%"></span></span>
        <span class="hbar-val">${fmtNum(entry.count)}</span>
      </button>`;
    })
    .join("");
}

function renderCwes() {
  const records = state.records.filter((record) => matches(record, state.filters, "cwe"));
  const counts = cweCounts(records).slice(0, 10);
  if (!counts.length) {
    els.cwes.innerHTML = emptyBlock("No weakness data for the current filters.");
    return;
  }
  const max = counts[0].count;
  const active = (state.filters.cwe || "").trim().toLowerCase();
  els.cwes.innerHTML = counts
    .map((entry) => {
      const isActive = active && entry.value.toLowerCase() === active;
      const name = CWE_NAMES[entry.value] || "Weakness class";
      const tip = `<strong>${esc(entry.value)}</strong> · ${esc(name)}<br>${fmtNum(entry.count)} CVEs`;
      return `<button type="button" class="hbar-row${isActive ? " is-active" : ""}" data-value="${esc(entry.value)}" data-tip="${esc(tip)}" aria-pressed="${isActive ? "true" : "false"}">
        <span class="hbar-label" title="${esc(entry.value + " · " + name)}">${esc(entry.value)}</span>
        <span class="hbar-track"><span class="hbar-fill" style="width:${((entry.count / max) * 100).toFixed(2)}%"></span></span>
        <span class="hbar-val">${fmtNum(entry.count)}</span>
      </button>`;
    })
    .join("");
}

function renderRansom() {
  const total = state.view.length;
  const known = state.view.filter((record) => record.knownRansomwareCampaignUse === "Known").length;
  const unknown = total - known;
  const pct = total ? (known / total) * 100 : 0;
  const triageYes = state.view.filter((record) => record.forensicTriage === "Yes").length;
  const triagePct = total ? (triageYes / total) * 100 : 0;

  els.donut.style.setProperty("--p", pct.toFixed(2));
  els.donut.setAttribute(
    "aria-label",
    total
      ? `${fmtNum(known)} of ${fmtNum(total)} vulnerabilities (${pct.toFixed(1)}%) have known ransomware use.`
      : "No vulnerabilities in the current view."
  );
  els.ransomPct.textContent = total ? `${pct.toFixed(0)}%` : "—";

  const rows = [
    { label: "Known ransomware use", count: known, dot: "dot-amber" },
    { label: "No known use", count: unknown, dot: "dot-slate" },
  ];
  els.ransomLegend.innerHTML = rows
    .map(
      (row) => `<li>
        <span class="dot ${row.dot}" aria-hidden="true"></span>
        <span>${row.label}</span>
        <span class="lg-count">${fmtNum(row.count)} <span class="muted">(${total ? ((row.count / total) * 100).toFixed(0) : 0}%)</span></span>
      </li>`
    )
    .join("");

  els.triageNote.innerHTML = total
    ? `<strong>${fmtNum(triageYes)}</strong> of ${fmtNum(total)} (${triagePct.toFixed(0)}%) are flagged for forensic triage.`
    : "No vulnerabilities in the current view.";
}

function cweChips(cwes) {
  if (!cwes.length) return `<span class="muted">—</span>`;
  const shown = cwes.slice(0, 3).map(
    (cwe) => `<span class="chip" title="${esc(CWE_NAMES[cwe] || "")}">${esc(cwe)}</span>`
  );
  if (cwes.length > 3) shown.push(`<span class="chip">+${cwes.length - 3}</span>`);
  return shown.join("");
}

function detailRow(record, hidden) {
  const id = `detail-r${record._order}`;
  const notes = record.notes ? linkify(record.notes) : "—";
  const action = record.requiredAction ? linkify(record.requiredAction) : "—";
  const description = record.shortDescription ? linkify(record.shortDescription) : "—";
  const cwes = record.cwes.length
    ? record.cwes
        .map((cwe) => `<span class="chip" title="${esc(CWE_NAMES[cwe] || "")}">${esc(cwe)}</span>`)
        .join("")
    : `<span class="muted">—</span>`;
  const nvd = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(record.cveID)}`;

  return `<tr class="detail-row" id="${id}" ${hidden ? "hidden" : ""}>
    <td colspan="6">
      <div class="detail-inner">
        <div class="detail-grid">
          <div><h3>Description</h3><p>${description}</p></div>
          <div><h3>Required action</h3><p>${action}</p></div>
          <div><h3>Weakness</h3><div class="detail-cwe">${cwes}</div></div>
          <div><h3>Deadlines &amp; flags</h3><p>
            Added ${esc(fmtDate(record.dateAdded))}<br>
            Federal due date ${esc(fmtDate(record.dueDate))}<br>
            Forensic triage: ${esc(record.forensicTriage === "Yes" ? "Required" : record.forensicTriage === "No" ? "Not required" : record.forensicTriage || "—")}<br>
            Ransomware use: ${esc(record.knownRansomwareCampaignUse || "—")}
          </p></div>
          <div class="detail-notes"><h3>Notes</h3><p>${notes}</p></div>
        </div>
        <div class="detail-links">
          <a href="${nvd}" target="_blank" rel="noopener noreferrer">NVD record ↗</a>
          <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer">CISA KEV catalog ↗</a>
          <span class="muted">Vendor: ${esc(record.vendorProject)} · Product: ${esc(record.product)}</span>
        </div>
      </div>
    </td>
  </tr>`;
}

function tableRow(record) {
  const open = state.expanded.has(record.cveID);
  const id = `detail-r${record._order}`;
  const isKnown = record.knownRansomwareCampaignUse === "Known";
  const today = startOfToday();
  const recent = record.ts && Date.now() - record.ts < 120 * 86_400_000;
  const overdue = record.dueTs && record.dueTs < today && recent;
  const dueBadge = overdue ? `<br><span class="badge badge-overdue">Past due</span>` : "";
  const ransom = isKnown
    ? `<span class="badge badge-known" title="CISA has observed this vulnerability used in ransomware campaigns">Known use</span>`
    : `<span class="badge badge-none" title="No known ransomware campaign use reported by CISA">No known use</span>`;

  return `<tr class="vrow${open ? " is-open" : ""}" data-cve="${esc(record.cveID)}" data-detail="${id}">
    <td>
      <div class="cve-cell">
        <button type="button" class="row-toggle" data-cve="${esc(record.cveID)}" aria-expanded="${open ? "true" : "false"}" aria-controls="${id}" aria-label="${open ? "Hide" : "Show"} details for ${esc(record.cveID)}">
          <span class="cve-id">${esc(record.cveID)}</span>
          <svg class="chev" viewBox="0 0 24 24" aria-hidden="true"><path d="m7 10 5 5 5-5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
        </button>
      </div>
    </td>
    <td>
      <div class="v-name">${esc(record.vulnerabilityName || "—")}</div>
      <div class="v-meta"><strong>${esc(record.vendorProject || "Unknown")}</strong> · ${esc(record.product || "Unknown")}</div>
    </td>
    <td>${ransom}</td>
    <td class="date-cell">${esc(fmtDate(record.dateAdded))}</td>
    <td class="due-cell">${esc(fmtDate(record.dueDate))}${dueBadge}</td>
    <td><div class="chips">${cweChips(record.cwes)}</div></td>
  </tr>
  ${detailRow(record, !open)}`;
}

function renderTable() {
  const rows = state.view;
  const pages = Math.max(1, Math.ceil(rows.length / state.pageSize));
  state.page = Math.min(Math.max(1, state.page), pages);
  const start = (state.page - 1) * state.pageSize;
  const slice = rows.slice(start, start + state.pageSize);

  if (!slice.length) {
    els.tableBody.innerHTML = `<tr class="empty-row"><td colspan="6">No vulnerabilities match the current filters. Try clearing a filter.</td></tr>`;
  } else {
    els.tableBody.innerHTML = slice.map(tableRow).join("");
  }

  els.pagerInfo.textContent = rows.length
    ? `Showing ${fmtNum(start + 1)}–${fmtNum(start + slice.length)} of ${fmtNum(rows.length)}`
    : "No results";
  els.pageLabel.textContent = `${state.page} / ${pages}`;
  els.firstPage.disabled = state.page <= 1;
  els.prevPage.disabled = state.page <= 1;
  els.nextPage.disabled = state.page >= pages;
  els.lastPage.disabled = state.page >= pages;

  const filtered = rows.length !== state.records.length;
  els.tableSub.textContent = `${fmtNum(rows.length)} CVEs${filtered ? ` · filtered from ${fmtNum(state.records.length)}` : ""}`;
  els.exportBtn.disabled = rows.length === 0;
}

function toggleRow(detailId, button) {
  const detail = document.getElementById(detailId);
  const row = button.closest("tr.vrow");
  const cveID = button.dataset.cve || (row && row.dataset.cve) || "";
  if (!detail) return;
  const open = detail.hidden;
  detail.hidden = !open;
  button.setAttribute("aria-expanded", open ? "true" : "false");
  button.setAttribute("aria-label", `${open ? "Hide" : "Show"} details for ${cveID}`);
  if (row) row.classList.toggle("is-open", open);
  if (open) state.expanded.add(cveID);
  else state.expanded.delete(cveID);
}

/* ------------------------------------------------------------------ */
/* Metadata                                                           */
/* ------------------------------------------------------------------ */
function updateMeta() {
  const meta = state.meta;
  if (!meta) return;
  els.metaVersion.textContent = meta.catalogVersion || "—";
  els.metaReleased.textContent = fmtDate((meta.dateReleased || "").slice(0, 10));
  els.metaCount.textContent = fmtNum(state.records.length);
  els.metaSynced.textContent = relTime(meta.loadedAt);
  els.footVersion.textContent = `catalog ${meta.catalogVersion || "unknown"}`;

  els.sourcePill.classList.remove("pill-muted", "pill-live", "pill-cache");
  if (meta.source === "live") {
    els.sourcePill.textContent = "live feed";
    els.sourcePill.classList.add("pill-live");
    els.sourcePill.title = "Fetched from cisa.gov";
  } else if (meta.source === "cache") {
    els.sourcePill.textContent = "cached feed";
    els.sourcePill.classList.add("pill-cache");
    els.sourcePill.title = "Served from the local cache";
  } else {
    els.sourcePill.textContent = "no data";
    els.sourcePill.classList.add("pill-muted");
  }
}

/* ------------------------------------------------------------------ */
/* Facets & control sync                                              */
/* ------------------------------------------------------------------ */
function buildFacets() {
  const years = Array.from(new Set(state.records.map((record) => record.year).filter(Boolean))).sort().reverse();
  els.yearSelect.innerHTML =
    `<option value="">All years</option>` +
    years.map((year) => `<option value="${esc(year)}">${esc(year)}</option>`).join("");

  const vendors = topCounts(state.records, (record) => record.vendorProject, 500);
  els.vendorList.innerHTML = vendors
    .map((entry) => `<option value="${esc(entry.value)}"></option>`)
    .join("");

  const cwes = cweCounts(state.records);
  els.cweList.innerHTML = cwes
    .map((entry) => `<option value="${esc(entry.value)}">${esc(CWE_NAMES[entry.value] || "")}</option>`)
    .join("");
}

function syncControls() {
  els.searchInput.value = state.filters.q;
  els.vendorInput.value = state.filters.vendor;
  els.cweInput.value = state.filters.cwe;
  els.yearSelect.value = state.filters.year;
  els.ransomSelect.value = state.filters.ransom;
  els.triageSelect.value = state.filters.triage;
  els.fromDate.value = state.filters.from;
  els.toDate.value = state.filters.to;
  els.pageSizeSelect.value = String(state.pageSize);

  $$(".seg").forEach((button) => {
    const active = button.dataset.mode === state.mode;
    button.classList.toggle("is-active", active);
    button.setAttribute("aria-pressed", active ? "true" : "false");
  });

  $$("thead th").forEach((th) => {
    const button = th.querySelector(".th-sort");
    if (!button) {
      th.setAttribute("aria-sort", "none");
      return;
    }
    if (button.dataset.key === state.sort.key) {
      th.setAttribute("aria-sort", state.sort.dir === "asc" ? "ascending" : "descending");
    } else {
      th.setAttribute("aria-sort", "none");
    }
  });
}

/* ------------------------------------------------------------------ */
/* URL state                                                          */
/* ------------------------------------------------------------------ */
function syncHash() {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(state.filters)) {
    if (value) params.set(key, value);
  }
  if (state.sort.key !== "dateAdded" || state.sort.dir !== "desc") {
    params.set("sort", `${state.sort.key}:${state.sort.dir}`);
  }
  if (state.page > 1) params.set("page", String(state.page));
  if (state.pageSize !== 25) params.set("rows", String(state.pageSize));
  if (state.mode !== "monthly") params.set("mode", state.mode);
  const hash = params.toString();
  const url = location.pathname + location.search + (hash ? `#${hash}` : "");
  try {
    history.replaceState(null, "", url);
  } catch {
    /* ignored (e.g. sandboxed iframe) */
  }
}

function applyHashToState() {
  if (!location.hash || location.hash.length < 2) {
    state.filters = { q: "", vendor: "", cwe: "", year: "", ransom: "", triage: "", from: "", to: "" };
    state.sort = { key: "dateAdded", dir: "desc" };
    state.page = 1;
    state.pageSize = 25;
    state.mode = "monthly";
    return;
  }
  const params = new URLSearchParams(location.hash.slice(1));
  for (const key of Object.keys(state.filters)) {
    if (params.has(key)) state.filters[key] = params.get(key) || "";
  }
  const sort = params.get("sort");
  if (sort && sort.includes(":")) {
    const [key, dir] = sort.split(":");
    const sortable = ["cveID", "vulnerabilityName", "knownRansomwareCampaignUse", "dateAdded", "dueDate"];
    if (sortable.includes(key) && (dir === "asc" || dir === "desc")) state.sort = { key, dir };
  }
  const page = Number(params.get("page"));
  if (Number.isInteger(page) && page > 0) state.page = page;
  const rows = Number(params.get("rows"));
  if ([25, 50, 100].includes(rows)) state.pageSize = rows;
  const mode = params.get("mode");
  if (mode === "yearly" || mode === "monthly") state.mode = mode;
}

/* ------------------------------------------------------------------ */
/* Data loading                                                       */
/* ------------------------------------------------------------------ */
function setLoading(loading) {
  document.body.classList.toggle("is-loading", loading);
}

function showError(message) {
  els.errorText.textContent = message;
  els.errorBanner.hidden = false;
  els.sourcePill.classList.remove("pill-live", "pill-cache", "pill-muted");
  els.sourcePill.textContent = "unavailable";
  els.sourcePill.classList.add("pill-muted");
}

function hideError() {
  els.errorBanner.hidden = true;
}

async function loadData({ silent = false } = {}) {
  if (!silent) setLoading(true);
  try {
    const response = await fetch("/api/kev", {
      headers: { Accept: "application/json" },
      cache: "no-cache",
    });
    if (!response.ok) {
      let message = `Server responded with HTTP ${response.status}.`;
      try {
        const payload = await response.json();
        if (payload && payload.error) message = payload.error;
      } catch {
        /* non-JSON error body */
      }
      throw new Error(message);
    }
    const payload = await response.json();
    if (!payload || !Array.isArray(payload.vulnerabilities)) {
      throw new Error("Catalog response did not contain a vulnerability list.");
    }
    state.meta = payload;
    state.records = payload.vulnerabilities.map(prepRecord);
    state.ready = true;
    hideError();
    buildFacets();
    syncControls();
    updateMeta();
    applyFilters({ resetPage: false });
  } catch (error) {
    showError(error.message || "Unknown error while loading the catalog.");
    if (!state.ready) {
      els.tableBody.innerHTML = `<tr class="empty-row"><td colspan="6">Catalog unavailable. Use Retry, or check the server log.</td></tr>`;
      els.filterSummary.textContent = "Catalog unavailable.";
    }
  } finally {
    setLoading(false);
  }
}

async function refreshFeed() {
  if (els.refreshBtn.disabled) return;
  els.refreshBtn.disabled = true;
  els.refreshBtn.classList.add("is-busy");
  try {
    const response = await fetch("/api/refresh", {
      method: "POST",
      headers: { Accept: "application/json" },
    });
    let payload = {};
    try {
      payload = await response.json();
    } catch {
      /* ignore */
    }
    if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
    toast(`Catalog refreshed · ${fmtNum(payload.count)} records (${payload.catalogVersion || "unknown version"})`);
    await loadData({ silent: true });
  } catch (error) {
    toast(`Refresh failed: ${error.message}`, true);
  } finally {
    els.refreshBtn.disabled = false;
    els.refreshBtn.classList.remove("is-busy");
  }
}

/* ------------------------------------------------------------------ */
/* CSV export                                                         */
/* ------------------------------------------------------------------ */
function csvCell(value) {
  let text = value == null ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function exportCsv() {
  if (!state.view.length) return;
  const columns = [
    ["cveID", "cveID"],
    ["vendorProject", "vendorProject"],
    ["product", "product"],
    ["vulnerabilityName", "vulnerabilityName"],
    ["dateAdded", "dateAdded"],
    ["dueDate", "dueDate"],
    ["knownRansomwareCampaignUse", "knownRansomwareCampaignUse"],
    ["forensicTriage", "forensicTriage"],
    ["cwes", "cwes"],
    ["shortDescription", "shortDescription"],
    ["requiredAction", "requiredAction"],
    ["notes", "notes"],
  ];
  const lines = [columns.map(([, header]) => csvCell(header)).join(",")];
  for (const record of state.view) {
    lines.push(
      columns
        .map(([key]) => csvCell(key === "cwes" ? record.cwes.join("; ") : record[key]))
        .join(",")
    );
  }
  const blob = new Blob(["\ufeff" + lines.join("\r\n")], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `cisa-kev-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  toast(`Exported ${fmtNum(state.view.length)} rows to CSV.`);
}

/* ------------------------------------------------------------------ */
/* Tooltip & toast                                                    */
/* ------------------------------------------------------------------ */
let toastTimer = 0;

function toast(message, isError = false) {
  els.toast.textContent = message;
  els.toast.classList.toggle("is-error", isError);
  els.toast.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    els.toast.hidden = true;
  }, 4500);
}

function showTooltip(html, x, y) {
  els.tooltip.innerHTML = html;
  els.tooltip.hidden = false;
  positionTooltip(x, y);
}

function positionTooltip(x, y) {
  if (els.tooltip.hidden) return;
  const half = Math.min(150, window.innerWidth / 2 - 12);
  const left = Math.min(Math.max(x, half), window.innerWidth - half);
  els.tooltip.style.left = `${left}px`;
  els.tooltip.style.top = `${Math.max(y, 52)}px`;
}

function hideTooltip() {
  els.tooltip.hidden = true;
}

/* ------------------------------------------------------------------ */
/* Events                                                             */
/* ------------------------------------------------------------------ */
function setFilter(key, value, { resetPage = true } = {}) {
  state.filters[key] = value;
  applyFilters({ resetPage });
}

function toggleDimension(key, value) {
  const current = (state.filters[key] || "").trim().toLowerCase();
  state.filters[key] = current && current === value.toLowerCase() ? "" : value;
  syncControls();
  applyFilters();
}

function bindEvents() {
  const debouncedApply = debounce(() => applyFilters(), 170);

  els.searchInput.addEventListener("input", () => {
    state.filters.q = els.searchInput.value;
    debouncedApply();
  });
  els.vendorInput.addEventListener("input", () => {
    state.filters.vendor = els.vendorInput.value;
    debouncedApply();
  });
  els.cweInput.addEventListener("input", () => {
    state.filters.cwe = els.cweInput.value;
    debouncedApply();
  });

  els.yearSelect.addEventListener("change", () => setFilter("year", els.yearSelect.value));
  els.ransomSelect.addEventListener("change", () => setFilter("ransom", els.ransomSelect.value));
  els.triageSelect.addEventListener("change", () => setFilter("triage", els.triageSelect.value));

  els.fromDate.addEventListener("change", () => {
    state.filters.from = els.fromDate.value;
    if (state.filters.from && state.filters.to && state.filters.from > state.filters.to) {
      state.filters.to = state.filters.from;
      els.toDate.value = state.filters.to;
    }
    applyFilters();
  });
  els.toDate.addEventListener("change", () => {
    state.filters.to = els.toDate.value;
    if (state.filters.from && state.filters.to && state.filters.from > state.filters.to) {
      state.filters.from = state.filters.to;
      els.fromDate.value = state.filters.from;
    }
    applyFilters();
  });

  els.resetBtn.addEventListener("click", () => {
    for (const key of Object.keys(state.filters)) state.filters[key] = "";
    syncControls();
    applyFilters();
    toast("Filters cleared.");
  });

  $$(".seg").forEach((button) => {
    button.addEventListener("click", () => {
      state.mode = button.dataset.mode === "yearly" ? "yearly" : "monthly";
      syncControls();
      renderTimeline();
      syncHash();
    });
  });

  $$(".th-sort").forEach((button) => {
    button.addEventListener("click", () => {
      const key = button.dataset.key;
      if (state.sort.key === key) {
        state.sort.dir = state.sort.dir === "asc" ? "desc" : "asc";
      } else {
        state.sort.key = key;
        state.sort.dir = key === "dateAdded" || key === "dueDate" ? "desc" : "asc";
      }
      syncControls();
      applyFilters();
    });
  });

  els.tableBody.addEventListener("click", (event) => {
    if (window.getSelection && String(window.getSelection()).length > 0) return;
    const button = event.target.closest(".row-toggle");
    if (button && els.tableBody.contains(button)) {
      toggleRow(button.getAttribute("aria-controls"), button);
      return;
    }
    const row = event.target.closest("tr.vrow");
    if (!row || !els.tableBody.contains(row)) return;
    if (event.target.closest("a, button")) return;
    const trigger = row.querySelector(".row-toggle");
    if (trigger) toggleRow(row.dataset.detail, trigger);
  });

  const goToPage = (page) => {
    state.page = page;
    renderTable();
    syncHash();
    const panel = $("#vulnerabilities");
    if (panel) panel.scrollIntoView({ behavior: "smooth", block: "start" });
  };
  els.firstPage.addEventListener("click", () => goToPage(1));
  els.prevPage.addEventListener("click", () => goToPage(state.page - 1));
  els.nextPage.addEventListener("click", () => goToPage(state.page + 1));
  els.lastPage.addEventListener("click", () => goToPage(Math.ceil(state.view.length / state.pageSize)));

  els.pageSizeSelect.addEventListener("change", () => {
    state.pageSize = Number(els.pageSizeSelect.value) || 25;
    state.page = 1;
    renderTable();
    syncHash();
  });

  els.vendors.addEventListener("click", (event) => {
    const button = event.target.closest("[data-value]");
    if (button) toggleDimension("vendor", button.dataset.value);
  });
  els.cwes.addEventListener("click", (event) => {
    const button = event.target.closest("[data-value]");
    if (button) toggleDimension("cwe", button.dataset.value);
  });

  els.exportBtn.addEventListener("click", exportCsv);
  els.refreshBtn.addEventListener("click", refreshFeed);
  els.retryBtn.addEventListener("click", () => loadData());
  els.themeBtn.addEventListener("click", toggleTheme);

  document.addEventListener("pointerover", (event) => {
    const holder = event.target.closest ? event.target.closest("[data-tip]") : null;
    if (!holder) return;
    showTooltip(holder.dataset.tip, event.clientX, event.clientY);
  });
  document.addEventListener("pointermove", (event) => {
    if (!els.tooltip.hidden) positionTooltip(event.clientX, event.clientY);
  });
  document.addEventListener("pointerout", (event) => {
    const holder = event.target.closest ? event.target.closest("[data-tip]") : null;
    if (!holder) return;
    if (event.relatedTarget && holder.contains(event.relatedTarget)) return;
    hideTooltip();
  });
  document.addEventListener("focusin", (event) => {
    const holder = event.target.closest ? event.target.closest("[data-tip]") : null;
    if (!holder) return;
    const rect = holder.getBoundingClientRect();
    showTooltip(holder.dataset.tip, rect.left + rect.width / 2, rect.top);
  });
  document.addEventListener("focusout", hideTooltip);

  document.addEventListener("keydown", (event) => {
    if (event.key === "/" && !/^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName)) {
      event.preventDefault();
      els.searchInput.focus();
    }
    if (event.key === "Escape") {
      hideTooltip();
      if (document.activeElement === els.searchInput && els.searchInput.value) {
        els.searchInput.value = "";
        state.filters.q = "";
        applyFilters();
      }
    }
  });

  window.addEventListener("hashchange", () => {
    applyHashToState();
    syncControls();
    applyFilters({ resetPage: false });
  });

  window.addEventListener("resize", () => {
    cancelAnimationFrame(resizeFrame);
    resizeFrame = requestAnimationFrame(() => {
      if (state.ready && Math.abs(els.timeline.clientWidth - timelineWidth) > 4) renderTimeline();
    });
  });

  setInterval(updateMeta, 60_000);
}

/* ------------------------------------------------------------------ */
/* Theme                                                              */
/* ------------------------------------------------------------------ */
function applyStoredTheme() {
  let theme = "dark";
  try {
    theme = localStorage.getItem("kev-theme") || "dark";
  } catch {
    /* storage unavailable */
  }
  document.documentElement.dataset.theme = theme === "light" ? "light" : "dark";
}

function toggleTheme() {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  try {
    localStorage.setItem("kev-theme", next);
  } catch {
    /* storage unavailable */
  }
  if (state.ready) renderTimeline();
}

/* ------------------------------------------------------------------ */
/* Init                                                               */
/* ------------------------------------------------------------------ */
function cacheElements() {
  els.filterSummary = $("#filter-summary");
  els.searchInput = $("#search-input");
  els.vendorInput = $("#vendor-input");
  els.cweInput = $("#cwe-input");
  els.vendorList = $("#vendor-list");
  els.cweList = $("#cwe-list");
  els.yearSelect = $("#year-select");
  els.ransomSelect = $("#ransom-select");
  els.triageSelect = $("#triage-select");
  els.fromDate = $("#from-date");
  els.toDate = $("#to-date");
  els.resetBtn = $("#reset-btn");
  els.kpiTotal = $("#kpi-total");
  els.kpiTotalSub = $("#kpi-total-sub");
  els.kpiRecent = $("#kpi-recent");
  els.kpiRecentSub = $("#kpi-recent-sub");
  els.kpiRansom = $("#kpi-ransom");
  els.kpiRansomSub = $("#kpi-ransom-sub");
  els.kpiVendors = $("#kpi-vendors");
  els.kpiVendorsSub = $("#kpi-vendors-sub");
  els.timeline = $("#timeline-chart");
  els.vendors = $("#vendors-chart");
  els.cwes = $("#cwes-chart");
  els.donut = $("#ransom-donut");
  els.ransomPct = $("#ransom-pct");
  els.ransomLegend = $("#ransom-legend");
  els.triageNote = $("#triage-note");
  els.tableBody = $("#table-body");
  els.tableSub = $("#table-sub");
  els.pagerInfo = $("#pager-info");
  els.pageLabel = $("#page-label");
  els.firstPage = $("#first-page");
  els.prevPage = $("#prev-page");
  els.nextPage = $("#next-page");
  els.lastPage = $("#last-page");
  els.pageSizeSelect = $("#page-size");
  els.exportBtn = $("#export-btn");
  els.refreshBtn = $("#refresh-btn");
  els.retryBtn = $("#retry-btn");
  els.themeBtn = $("#theme-btn");
  els.errorBanner = $("#error-banner");
  els.errorText = $("#error-text");
  els.metaVersion = $("#meta-version");
  els.metaReleased = $("#meta-released");
  els.metaCount = $("#meta-count");
  els.metaSynced = $("#meta-synced");
  els.sourcePill = $("#source-pill");
  els.footVersion = $("#foot-version");
  els.tooltip = $("#tooltip");
  els.toast = $("#toast");
}

function init() {
  applyStoredTheme();
  cacheElements();
  applyHashToState();
  bindEvents();
  setLoading(true);
  loadData();
}

init();
