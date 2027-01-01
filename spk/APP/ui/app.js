// Clicks inside the iframe never reach the DSM document, so ask the DSM window
// to come to the front. No-op when opened standalone (not inside a DSM window).
function raiseDsmWindow() {
  try {
    if (window.parent === window) return;
    window.parent.SYNO.SDS.AutoBan.Utils.ApplicationWindow.raiseWindow();
  } catch (e) {
    /* parent not accessible or window not available */
  }
}
document.addEventListener("mousedown", raiseDsmWindow, true);
document.addEventListener("touchstart", raiseDsmWindow, true);

const I18N = {};
const apiBase = location.pathname.endsWith(".cgi") ? location.pathname : "";
let telemetryInfo = null;

function t(key) {
  return I18N[key] || key;
}

function applyI18n() {
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = t(el.dataset.i18n);
  });
  document.querySelectorAll("[data-i18n-html]").forEach((el) => {
    el.innerHTML = t(el.dataset.i18nHtml);
  });
  document.querySelectorAll("[data-i18n-href]").forEach((el) => {
    el.href = t(el.dataset.i18nHref);
  });
  document.querySelectorAll("[data-i18n-title]").forEach((el) => {
    const text = t(el.dataset.i18nTitle);
    el.title = text;
    el.setAttribute("aria-label", text);
  });
  document.querySelectorAll("[data-i18n-label]").forEach((el) => {
    el.setAttribute("aria-label", t(el.dataset.i18nLabel));
  });
  document.querySelectorAll("[data-help]").forEach((el) => {
    const text = t(el.dataset.help);
    el.dataset.tip = text;
    if (el.tagName === "BUTTON") el.setAttribute("aria-label", text);
  });
  document.title = t("lang_app_title");
  fillWorksAsk(telemetryInfo);
  renderChartSpans();
  fillTelemetryHelp(telemetryInfo);
}

function fieldTip() {
  let tip = document.getElementById("field-tip");
  if (!tip) {
    tip = document.createElement("div");
    tip.id = "field-tip";
    tip.className = "field-tip";
    tip.setAttribute("role", "tooltip");
    document.body.append(tip);
  }
  return tip;
}

function placeFieldTip(btn) {
  const text = btn.dataset.tip || "";
  const tip = fieldTip();
  if (!text) {
    tip.classList.remove("show");
    return;
  }
  tip.textContent = text;
  tip.classList.add("show");
  tip.style.left = "0px";
  tip.style.top = "0px";
  const rect = btn.getBoundingClientRect();
  const margin = 8;
  const w = tip.offsetWidth;
  const h = tip.offsetHeight;
  let left = rect.left;
  let top = rect.top - h - margin;
  if (left + w > window.innerWidth - margin) left = window.innerWidth - margin - w;
  if (left < margin) left = margin;
  if (top < margin) top = rect.bottom + margin;
  if (top + h > window.innerHeight - margin) top = Math.max(margin, window.innerHeight - margin - h);
  tip.style.left = `${left}px`;
  tip.style.top = `${top}px`;
}

function hideFieldTip() {
  fieldTip().classList.remove("show");
}

function bindFieldTips() {
  document.addEventListener("mouseover", (ev) => {
    const btn = ev.target.closest && ev.target.closest("[data-tip]");
    if (btn) placeFieldTip(btn);
    else hideFieldTip();
  });
  document.addEventListener("focusin", (ev) => {
    const btn = ev.target.closest && ev.target.closest("[data-tip]");
    if (btn) placeFieldTip(btn);
  });
  document.addEventListener("focusout", (ev) => {
    const btn = ev.target.closest && ev.target.closest("[data-tip]");
    if (btn) hideFieldTip();
  });
  window.addEventListener("scroll", hideFieldTip, true);
}

async function api(action, opts, query) {
  let url = apiBase ? `${apiBase}?action=${encodeURIComponent(action)}` : `/api/${action}`;
  url += (url.includes("?") ? "&" : "?") + "_=" + Date.now() + (query ? "&" + query : "");
  const res = await fetch(url, Object.assign({ cache: "no-store" }, opts));
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || res.statusText);
    err.status = res.status;
    throw err;
  }
  return data;
}

let noticeTimer = 0;

function notice(text) {
  const el = document.getElementById("notice");
  el.textContent = text;
  clearTimeout(noticeTimer);
  // Errors stay longer, there is more to read.
  if (text) noticeTimer = setTimeout(() => { el.textContent = ""; }, text.startsWith(t("lang_error")) ? 20000 : 6000);
}

/* Tabs */
function openTab(name) {
  for (const btn of document.querySelectorAll(".tabs button")) {
    const on = btn.id === "open-" + name;
    btn.setAttribute("aria-selected", String(on));
    btn.tabIndex = on ? 0 : -1;
    document.getElementById(btn.getAttribute("aria-controls")).hidden = !on;
  }
  window.scrollTo(0, 0);
  drawProtectAlert();
  fitCharts();
}

function tabOpen(name) {
  return !document.getElementById("tab-" + name).hidden;
}

/* state: "" (nothing), "mark" or "mark bad" */
function markTab(name, state) {
  document.getElementById("open-" + name).className = state;
}

document.querySelector(".tabs").addEventListener("click", (ev) => {
  const btn = ev.target.closest("button");
  if (btn) openTab(btn.id.slice(5));
});
document.querySelector(".tabs").addEventListener("keydown", (ev) => {
  const list = [...document.querySelectorAll(".tabs button:not([hidden])")];
  const now = list.indexOf(document.activeElement);
  const next = { ArrowLeft: now - 1, ArrowRight: now + 1, Home: 0, End: list.length - 1 }[ev.key];
  if (next === undefined || now < 0) return;
  ev.preventDefault();
  const btn = list[(next + list.length) % list.length];
  openTab(btn.id.slice(5));
  btn.focus();
});

function clearWorksNotices() {
  const bannerNotice = document.getElementById("works-banner-notice");
  const rowNotice = document.getElementById("works-row-notice");
  if (bannerNotice) bannerNotice.replaceChildren();
  if (rowNotice) rowNotice.replaceChildren();
}

function fillWorksNotice(el, text, withIssues) {
  if (!el) return;
  if (!withIssues) {
    el.replaceChildren(document.createTextNode(text));
    return;
  }
  const link = document.createElement("a");
  link.href = "https://github.com/geimist/AutoBan/issues";
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.textContent = t("lang_buttonissues");
  el.replaceChildren(document.createTextNode(text + " "), link);
}

function showWorksReaction(kind, fromBanner) {
  const text = kind === "1" ? t("lang_works_thanks") : t("lang_works_sorry");
  const withIssues = kind === "0";
  const banner = document.getElementById("works-banner");
  const ask = banner && banner.querySelector(".works-ask");
  const bannerNotice = document.getElementById("works-banner-notice");
  const rowNotice = document.getElementById("works-row-notice");
  clearWorksNotices();
  if (fromBanner && banner) {
    if (ask) ask.hidden = true;
    banner.hidden = false;
    fillWorksNotice(bannerNotice, text, withIssues);
  } else {
    fillWorksNotice(rowNotice, text, withIssues);
  }
}

function worksAskText(info) {
  const version = (info && info.version) || "";
  return t("lang_works_ask").split("{version}").join(version).replace(/\s{2,}/g, " ").trim();
}

function fillWorksAsk(info) {
  const el = document.querySelector("#works-banner [data-i18n='lang_works_ask']");
  if (el) el.textContent = worksAskText(info);
}

function fillTelemetryHelp(info) {
  const btn = document.querySelector('[data-help="lang_help_telemetry"]');
  if (!btn) return;
  const src = info || {};
  const blank = "—";
  let works = t("lang_works_unset");
  if (src.works === "1") works = t("lang_works_yes");
  else if (src.works === "0") works = t("lang_works_no");
  const text = t("lang_help_telemetry")
    .split("{device}").join(src.device || blank)
    .split("{dsm}").join(src.dsm || blank)
    .split("{dsm_build}").join(src.dsm_build || blank)
    .split("{version}").join(src.version || blank)
    .split("{arch}").join(src.arch || blank)
    .split("{uuid}").join(src.uuid || blank)
    .split("{works}").join(works);
  btn.dataset.tip = text;
  btn.setAttribute("aria-label", text);
}

function renderWorks(info, opts) {
  telemetryInfo = info || null;
  fillWorksAsk(info);
  const keepReaction = !!(opts && opts.keepReaction);
  const banner = document.getElementById("works-banner");
  const ask = banner && banner.querySelector(".works-ask");
  const showAsk = !!(info && info.show_prompt);
  if (banner) {
    if (showAsk) {
      banner.hidden = false;
      if (ask) ask.hidden = false;
      if (!keepReaction) clearWorksNotices();
    } else if (!keepReaction) {
      banner.hidden = true;
      if (ask) ask.hidden = false;
      clearWorksNotices();
    }
  }
  const state = document.getElementById("works-state");
  if (state) {
    if (!info || !info.works) state.textContent = t("lang_works_unset");
    else if (info.works === "1") state.textContent = t("lang_works_state_yes");
    else state.textContent = t("lang_works_state_no");
  }
  const yes = document.getElementById("works-set-yes");
  const no = document.getElementById("works-set-no");
  if (yes) yes.classList.toggle("on", !!(info && info.works === "1"));
  if (no) no.classList.toggle("on", !!(info && info.works === "0"));
  fillTelemetryHelp(info);
}

async function postWorks(body, kind) {
  const banner = document.getElementById("works-banner");
  const askEl = banner && banner.querySelector(".works-ask");
  const fromBanner = !!(banner && !banner.hidden && askEl && !askEl.hidden);
  const buttons = document.querySelectorAll("#works-banner button, .works-row button");
  buttons.forEach((btn) => { btn.disabled = true; });
  try {
    const data = await api("telemetry", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const keepReaction = kind === "1" || kind === "0";
    renderWorks(data, { keepReaction });
    if (keepReaction) showWorksReaction(kind, fromBanner);
    else clearWorksNotices();
  } catch (err) {
    notice(t("lang_error") + ": " + err.message);
  } finally {
    buttons.forEach((btn) => { btn.disabled = false; });
  }
}

function showLegacyTask(data) {
  const el = document.getElementById("legacy-task");
  if (!el) return;
  const tasks = data && Array.isArray(data.tasks) ? data.tasks : [];
  const names = tasks.map((task) => String(task.name || task.id || "").trim()).filter(Boolean);
  if (!names.length) {
    el.hidden = true;
    el.textContent = "";
    return;
  }
  const key = names.length > 1 ? "lang_legacy_tasks" : "lang_legacy_task";
  el.textContent = t(key).split("{name}").join(names.join(", "));
  el.hidden = false;
}

function linesToJson(text) {
  const list = text.split(/\n/).map((s) => s.trim()).filter(Boolean);
  return JSON.stringify(list);
}

function jsonToLines(raw) {
  try {
    const list = JSON.parse(raw || "[]");
    return Array.isArray(list) ? list.join("\n") : "";
  } catch {
    return raw || "";
  }
}

const INTERVALS = [5, 10, 30, 60, 120, 720, 1440];

const BLOCKLIST_BASE = "https://lists.blocklist.de/lists/";
const BLOCKLIST_TYPES = [
  "all", "ssh", "mail", "apache", "imap", "ftp", "sip", "bots", "strongips", "ircbot", "bruteforcelogin",
];

// One type has its own address. For several types the folder is stored and the script loads each list.
function blocklistURL(typ) {
  const list = typ || "all";
  return list.includes(",") ? BLOCKLIST_BASE : `${BLOCKLIST_BASE}${list}.txt`;
}

// Type of a single blocklist.de list, or "" for any other address.
function typeFromURL(url) {
  const match = /^https:\/\/lists\.blocklist\.de\/lists\/([a-z]+)\.txt$/.exec(url.trim());
  return match && BLOCKLIST_TYPES.includes(match[1]) ? match[1] : "";
}

function typeBoxes() {
  return [...document.querySelectorAll("#types-menu input")];
}

// "all" contains the other lists, only strongips has additional addresses.
function readTypes() {
  const boxes = typeBoxes();
  const all = boxes.some((box) => box.value === "all" && box.checked);
  for (const box of boxes) {
    box.disabled = all && box.value !== "all" && box.value !== "strongips";
    if (box.disabled) box.checked = false;
    box.parentElement.classList.toggle("off", box.disabled);
  }
  const typ = boxes.filter((box) => box.checked).map((box) => box.value).join(",") || "all";
  document.querySelector("[name=blocklist_typ]").value = typ;
  const text = document.getElementById("types-text");
  text.textContent = typ.replaceAll(",", ", ");
  text.title = text.textContent;
  return typ;
}

function setTypes(typ) {
  const list = (typ || "all").split(",");
  for (const box of typeBoxes()) box.checked = list.includes(box.value);
  readTypes();
}

function openTypes(open) {
  const menu = document.getElementById("types-menu");
  if (menu.hidden === !open) return;
  menu.hidden = !open;
  document.getElementById("types-toggle").setAttribute("aria-expanded", String(open));
  // Shows "all" as checked if nothing was selected.
  if (!open) setTypes(document.querySelector("[name=blocklist_typ]").value);
}

function shownSource(s) {
  const typ = s.blocklist_typ || "all";
  const url = (s.source_url || "").trim();
  if (!url) return blocklistURL(typ);
  return url;
}

function nearestInterval(raw) {
  const n = Number(raw);
  let best = INTERVALS[0];
  let diff = Infinity;
  for (const value of INTERVALS) {
    const d = Math.abs(value - n);
    if (d < diff) {
      best = value;
      diff = d;
    }
  }
  return best;
}

function intervalText(minutes) {
  return minutes === 1 ? `1 ${t("lang_minute")}` : `${minutes} ${t("lang_minutes")}`;
}

function setIntervalMinutes(raw) {
  const minutes = nearestInterval(raw);
  const index = INTERVALS.indexOf(minutes);
  document.getElementById("interval-range").value = String(index);
  document.querySelector("[name=interval_minutes]").value = String(minutes);
  document.getElementById("interval-label").textContent = intervalText(minutes);
}

function fillForm(s) {
  const form = document.getElementById("settings");
  for (const el of form.elements) {
    if (!el.name || !(el.name in s)) continue;
    if (el.type === "checkbox") el.checked = s[el.name] === "1";
    else if (el.name === "extra_sources") el.value = jsonToLines(s[el.name]);
    else if (el.name === "source_url") el.value = shownSource(s);
    else if (el.name === "blocklist_typ") setTypes(typeFromURL(shownSource(s)) || s[el.name]);
    else if (el.name === "geoip_countries") {
      try { el.value = JSON.parse(s[el.name]).join(", "); }
      catch { el.value = s[el.name]; }
    } else if (el.name === "interval_minutes") setIntervalMinutes(s[el.name]);
    else el.value = s[el.name];
  }
  if (!s.source_url) {
    const source = form.elements.source_url;
    if (source) source.value = shownSource(s);
  }
}

/* What the form looked like when it was loaded or saved last. */
let savedForm = "";

function formChanged() {
  return savedForm !== "" && JSON.stringify(readForm()) !== savedForm;
}

/* 0 days: imported entries stay for good. AutoBan never touches permanent entries
   again, because they could also come from the user or from DSM. */
function keepsForever(data) {
  return data.delete_ip_after !== "" && Number(data.delete_ip_after) === 0;
}

function drawUnsaved() {
  const changed = formChanged();
  document.getElementById("forever-warn").hidden = !keepsForever(readForm());
  document.getElementById("unsaved").hidden = !changed;
  markTab("settings", changed ? "mark" : "");
}

function readForm() {
  const form = document.getElementById("settings");
  const data = {};
  for (const el of form.elements) {
    if (!el.name) continue;
    if (el.type === "checkbox") data[el.name] = el.checked ? "1" : "0";
    else if (el.name === "extra_sources") data[el.name] = linesToJson(el.value);
    else if (el.name === "geoip_countries") {
      const list = el.value.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
      data[el.name] = JSON.stringify(list);
    } else data[el.name] = el.value.trim();
  }
  return data;
}

function fmtTime(unix) {
  if (!unix || unix < 86400) return t("lang_time_unknown");
  const d = new Date(unix * 1000);
  return d.toLocaleString();
}

function fmtDuration(ms) {
  ms = ms || 0;
  if (ms < 1000) return `${ms} ms`;
  const sec = Math.round(ms / 1000);
  const m = Math.floor(sec / 60);
  return m > 0 ? `${m}m ${sec % 60}s` : `${sec}s`;
}

function renderRuns(runs) {
  const body = document.getElementById("runs");
  body.replaceChildren();
  if (!runs || !runs.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 10;
    td.className = "empty";
    td.textContent = t("lang_stats_empty");
    tr.append(td);
    body.append(tr);
    return;
  }
  for (const run of runs) {
    const tr = document.createElement("tr");
    const cells = [
      fmtTime(run.started_at),
      t("lang_status_" + run.status) || run.status,
      fmtDuration(run.duration_ms),
      run.added, run.diffs, run.expired, run.online_count,
      run.count_before, run.count_after, run.geoip_skip,
    ];
    for (const value of cells) {
      const td = document.createElement("td");
      td.textContent = value;
      tr.append(td);
    }
    body.append(tr);
  }
}

/* Overview */
function drawTile(name, value, note, dot, link) {
  setText(`tile-${name}-value`, value);
  document.getElementById(`tile-${name}-value`).classList.toggle("long", value.length > 14);
  // link: the note leads to where the feature is turned on
  setText(`tile-${name}-note`, link ? t("lang_protect_on") + " ›" : note);
  document.getElementById(`tile-${name}-note`).classList.toggle("link", !!link);
  const el = document.getElementById(`tile-${name}-dot`);
  el.hidden = dot === undefined;
  el.className = "tile-dot " + (dot || "");
}

function newestRun() {
  return latestRuns.reduce((best, run) => (!best || run.started_at > best.started_at ? run : best), null);
}

function drawRunTiles() {
  // Single runs are only kept for two days, older ones as sums per day.
  const run = newestRun() || (lastDay && { count_after: lastDay.total, online_count: lastDay.online, added: lastDay.added });
  drawTile("list", run ? (run.count_after || 0).toLocaleString() : "–",
    run ? fill("lang_tile_list_note", { count: (run.online_count || 0).toLocaleString() }) : "");
  if (lastRunning) return drawTile("run", t("lang_running"), "", "wait");
  if (!run) return drawTile("run", "–", t("lang_stats_empty"));
  if (!run.started_at) {
    const [year, month, day] = lastDay.day.split("-").map(Number);
    const date = new Date(year, month - 1, day).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
    const added = fill("lang_tile_run_added", { count: (run.added || 0).toLocaleString() });
    return drawTile("run", date, scheduler === false ? added + " · " + t("lang_scheduler_off") : added, "");
  }
  const when = new Date(run.started_at * 1000);
  const options = { hour: "2-digit", minute: "2-digit" };
  if (dayKey(run.started_at) !== dayKey(Date.now() / 1000)) Object.assign(options, { day: "numeric", month: "short" });
  const good = run.status === "ok" || run.status === "recovery";
  let note = good ? fill("lang_tile_run_added", { count: (run.added || 0).toLocaleString() }) : t("lang_status_" + run.status);
  if (scheduler === false) note += " · " + t("lang_scheduler_off");
  // Green only while new runs follow. Before the first answer there is no dot.
  const dot = !good ? "bad" : scheduler ? "good" : scheduler === false ? "" : undefined;
  drawTile("run", when.toLocaleString(undefined, options), note, dot);
}

/* On a router the tab only contains the counter. */
function drawProtectTab() {
  const tab = document.getElementById("open-protect");
  const web = !!(protectInfo && protectInfo.available);
  tab.hidden = !web && !(hitsInfo && hitsInfo.available);
  tab.dataset.i18n = !web && hitsInfo && !hitsInfo.web ? "lang_chart_hits" : "lang_tab_protect";
  tab.textContent = t(tab.dataset.i18n);
}

function drawProtectTile() {
  const p = protectInfo;
  const box = document.getElementById("tile-protect");
  box.hidden = !(p && p.available);
  drawProtectTab();
  if (box.hidden) return;
  const off = p.status === "off" || p.status === "disabled";
  const confirming = p.status === "pending" && p.active;
  const status = t("lang_protect_status_" + (off ? "off" : confirming ? "active" : p.status));
  let note = "";
  if (confirming) note = t("lang_tile_confirm");
  else if (p.status === "active") note = protectCovered("lang_tile_covered", p);
  drawTile("protect", status.replace(/[.。]$/, ""), note, !p.guard && p.status !== "off" ? "bad" : PROTECT_DOTS[p.status] || "", off);
}

function drawHitsTile() {
  const info = hitsInfo;
  document.getElementById("tile-hits").hidden = !info.available;
  if (!info.available) return;
  if (!info.enabled) return drawTile("hits", t("lang_hits_status_off").replace(/[.。]$/, ""), "", "", true);
  const today = info.days.find((point) => point.day === dayKey(Date.now() / 1000)) || {};
  const open = today.web_open || 0;
  const denied = today.web_denied || 0;
  const notes = [];
  if (denied || !open) notes.push(fill("lang_tile_hits_note", { count: denied.toLocaleString() }));
  if (open) notes.push(fill("lang_tile_hits_open", { count: open.toLocaleString() }));
  drawTile("hits", (open + denied + (today.other || 0)).toLocaleString(), info.web ? notes.join(", ") : "");
}

/* One chart is visible, the attempts only if there is something to show. */
let chartKind = "list";

function drawChartKind() {
  const info = hitsInfo;
  const both = !!(info && info.available && (info.enabled || info.days.length));
  const kind = both ? chartKind : "list";
  document.getElementById("chart-kind").hidden = !both;
  document.getElementById("chart-title").hidden = both;
  document.getElementById("list-plot").hidden = kind !== "list";
  document.getElementById("hits-plot").hidden = kind !== "hits";
  for (const btn of document.querySelectorAll("#chart-kind button")) {
    btn.setAttribute("aria-pressed", String(btn.dataset.kind === kind));
  }
  fitCharts();
}

/* A chart that was drawn while it was hidden has the wrong width. */
function fitCharts() {
  for (const chart of [HISTORY_CHART, HITS_CHART]) {
    const w = Math.round(document.getElementById(chart.id).clientWidth);
    if (w && chart.points && chart.points.length && w !== chart.width) drawChart(chart, chart.points);
  }
}

function showChart(kind) {
  chartKind = kind;
  drawChartKind();
  document.getElementById("charts").scrollIntoView({ block: "nearest", behavior: "smooth" });
}

document.getElementById("chart-kind").addEventListener("click", (ev) => {
  const btn = ev.target.closest("button");
  if (btn) showChart(btn.dataset.kind);
});
document.querySelector("#tile-list .tile-open").addEventListener("click", () => showChart("list"));
document.querySelector("#tile-run .tile-open").addEventListener("click", () => openTab("system"));
document.querySelector("#tile-protect .tile-open").addEventListener("click", () => openTab("protect"));
document.querySelector("#tile-hits .tile-open").addEventListener("click", () => {
  if (hitsInfo && hitsInfo.enabled) return showChart("hits");
  openTab("protect");
  document.getElementById("hits").scrollIntoView();
});

function slotLabel(name) {
  return t("lang_slot_" + name) || name;
}

function renderBackups(slots) {
  const list = document.getElementById("backups");
  const restore = document.getElementById("restore");
  const previous = list.value;
  list.replaceChildren();
  if (!slots || !slots.length) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = t("lang_backup_empty");
    list.append(opt);
    list.disabled = true;
    restore.disabled = true;
    return;
  }
  list.disabled = false;
  restore.disabled = false;
  for (const slot of slots) {
    const opt = document.createElement("option");
    opt.value = slot.name;
    opt.textContent = `${slotLabel(slot.name)} · ${fmtTime(slot.unix)}`;
    list.append(opt);
  }
  if ([...list.options].some((opt) => opt.value === previous)) list.value = previous;
}

/* Daily history: one panel per scale, all panels share the time axis and the crosshair. */
const CHART_SPANS = [7, 30, 90, 365, 0];
const HISTORY_CHART = {
  id: "chart",
  empty: "lang_chart_empty",
  panels: [
    { height: 220, series: [
      { key: "total", type: "area", label: "lang_chart_total", help: "lang_chart_help_total" },
      { key: "online", type: "line", label: "lang_chart_online", help: "lang_chart_help_online" },
      { key: "added", type: "bar", label: "lang_chart_added", help: "lang_chart_help_added" },
    ] },
  ],
};
/* A router has no websites, so there is only one sum. */
const ROUTER_HITS = [{ key: "other", type: "stack", label: "lang_chart_hits", help: "lang_hits_more_router" }];
/* Attempts add up, so the numbers above the chart are sums of the whole range. */
const HITS_CHART = {
  id: "hits-chart",
  empty: "lang_hits_empty",
  sum: true,
  panels: [
    { height: 220, series: [
      { key: "web_denied", type: "stack", label: "lang_hits_denied", help: "lang_hits_more_web" },
      { key: "web_open", type: "stack", label: "lang_hits_open", help: "lang_hits_more_web" },
      { key: "other", type: "stack", label: "lang_hits_other", help: "lang_hits_more_other" },
    ] },
  ],
};
const DAY_MS = 86400000;

let chartSpan = 30; // both charts always show the same range
let chartRequest = 0;
let hitsRequest = 0;

function renderChartSpans() {
  for (const group of document.querySelectorAll(".spans")) {
    group.setAttribute("aria-label", t("lang_chart_span"));
    group.replaceChildren(...CHART_SPANS.map((span) => {
      const btn = htmlEl("button", "", span ? `${span} ${t("lang_chart_days")}` : t("lang_chart_all"));
      btn.type = "button";
      btn.dataset.span = span;
      btn.setAttribute("aria-pressed", String(span === chartSpan));
      btn.addEventListener("click", () => {
        chartSpan = span;
        for (const other of document.querySelectorAll(".spans button")) {
          other.setAttribute("aria-pressed", String(other.dataset.span === btn.dataset.span));
        }
        loadChart();
        loadHits();
      });
      return btn;
    }));
  }
}

let latestRuns = [];
let lastDay = null;

function dayKey(unix) {
  const d = new Date(unix * 1000);
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${d.getFullYear()}-${m}-${day}`;
}

function pointFromRuns(runs) {
  if (!runs || !runs.length) return null;
  const sorted = [...runs].sort((a, b) => a.started_at - b.started_at);
  const today = dayKey(sorted[sorted.length - 1].started_at);
  const same = sorted.filter((run) => dayKey(run.started_at) === today);
  const last = same[same.length - 1];
  return {
    day: today,
    online: last.online_count || 0,
    added: same.reduce((sum, run) => sum + (run.added || 0), 0),
    total: last.count_after || 0,
  };
}

function svgEl(name, attrs) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", name);
  for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, String(value));
  return el;
}

function htmlEl(name, className, text) {
  const el = document.createElement(name);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

/* Days are calendar dates, so count and format them in UTC. */
function dayMs(day) {
  return Date.parse(day + "T00:00:00Z");
}

function fmtDay(ms, options) {
  return new Date(ms).toLocaleDateString(undefined, { timeZone: "UTC", ...options });
}

/* Round tick values: 0 and two to four steps of 1, 2, 2.5 or 5 times a power of ten. */
function chartTicks(max, count) {
  const raw = Math.max(max, 1) / count;
  const base = 10 ** Math.floor(Math.log10(raw));
  let step = [1, 2, 2.5, 5, 10].find((f) => f * base >= raw) * base;
  step = Math.max(1, Math.ceil(step));
  const ticks = [0];
  while (ticks[ticks.length - 1] < max || ticks.length < 2) ticks.push(ticks.length * step);
  return ticks;
}

function fmtTick(value, top) {
  return value.toLocaleString(undefined, top >= 10000 ? { notation: "compact" } : {});
}

/* A column with a rounded top that stands on the baseline. */
function barPath(x, y, w, bottom) {
  const r = Math.min(4, w / 2, bottom - y);
  return `M${x},${bottom}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${bottom}Z`;
}

/* Columns of several parts with a gap in between. The first series stands on the baseline. */
function drawStack(svg, series, points, xAt, yAt, bottom, band) {
  const w = Math.max(1, Math.min(24, band - 2, band * 0.7));
  for (const point of points) {
    const x = xAt(point) - w / 2;
    const parts = series.filter((item) => point[item.key] > 0);
    let sum = 0;
    let low = bottom;
    parts.forEach((item, i) => {
      sum += point[item.key];
      const y = Math.min(yAt(sum), low - 1);
      const cls = `c-${item.key} bar`;
      if (i === parts.length - 1) svg.append(svgEl("path", { d: barPath(x, y, w, low), class: cls }));
      else svg.append(svgEl("rect", { x, y, width: w, height: low - y, class: cls }));
      low = y - (w > 3 ? 2 : 0);
    });
  }
}

/* Columns stand between the fill of the area and all curves, so nothing is hidden. */
function drawSeries(svg, series, points, xAt, yAt, bottom, band) {
  const fills = svgEl("g", {});
  const bars = svgEl("g", {});
  const curves = svgEl("g", {});
  svg.append(fills, bars, curves);
  // The main series is first in the legend and is drawn on top.
  for (const item of [...series].reverse()) {
    if (item.type === "bar") drawBars(bars, item, points, xAt, yAt, bottom, band);
    else drawCurve(fills, curves, item, points, xAt, yAt, bottom, band);
  }
}

function drawBars(group, item, points, xAt, yAt, bottom, band) {
  const w = Math.max(1, Math.min(24, band - 2, band * 0.7));
  for (const point of points) {
    if (!point[item.key]) continue;
    const y = Math.min(yAt(point[item.key]), bottom - 1);
    const x = xAt(point) - w / 2;
    // A frame needs some room. Very narrow or low columns are only filled.
    const framed = w >= 5 && bottom - y >= 3;
    const d = barPath(x, y, w, bottom);
    if (!framed) {
      group.append(svgEl("path", { d, class: `c-${item.key} bar thin` }));
      continue;
    }
    // A light layer below keeps the color clean on top of the area.
    // The frame lies inside the column and is open at the baseline.
    group.append(
      svgEl("path", { d, class: "bar-back" }),
      svgEl("path", { d, class: `c-${item.key} bar glass` }),
      svgEl("path", { d: barPath(x + 0.75, y + 0.75, w - 1.5, bottom).slice(0, -1), class: `c-${item.key} frame` }),
    );
  }
}

function drawCurve(fills, curves, item, points, xAt, yAt, bottom, band) {
  const cls = "c-" + item.key;
  // Days without a run are missing. Only a faint line bridges them.
  const parts = [];
  points.forEach((point, i) => {
    if (i && point.ms - points[i - 1].ms === DAY_MS) parts[parts.length - 1].push(point);
    else parts.push([point]);
  });
  const first = points[0];
  const last = points[points.length - 1];
  // A value stands for the whole day, so the curve goes on to the edges of the plot.
  const start = xAt(first) - band / 2;
  const end = xAt(last) + band / 2;
  const xy = (part) => {
    const list = part.map((point) => [xAt(point), yAt(point[item.key])]);
    if (part[0] === first) list.unshift([start, list[0][1]]);
    if (part[part.length - 1] === last) list.push([end, list[list.length - 1][1]]);
    return list;
  };
  parts.forEach((part, i) => {
    if (i) {
      const before = parts[i - 1];
      const gap = [before[before.length - 1], part[0]].map((point) => `${xAt(point)},${yAt(point[item.key])}`);
      curves.append(svgEl("polyline", { points: gap.join(" "), class: cls + " gap" }));
    }
    const list = xy(part);
    const [x, y] = list[list.length - 1];
    if (list.length > 1) {
      if (item.type === "area") fills.append(svgEl("polygon", { points: `${list.join(" ")} ${x},${bottom} ${list[0][0]},${bottom}`, class: cls + " wash" }));
      curves.append(svgEl("polyline", { points: list.join(" "), class: cls + " line" }));
    }
    const newest = i === parts.length - 1;
    if (item.type === "area" && (part.length === 1 || newest)) {
      curves.append(svgEl("circle", { cx: x, cy: y, r: newest ? 5 : 4, class: cls + " dot" }));
    }
  });
}

function drawChart(chart, points) {
  chart.points = (points || []).map((point) => ({ ...point, ms: dayMs(point.day) }));
  points = chart.points;
  const all = chart.panels.flatMap((panel) => panel.series);
  const host = document.getElementById(chart.id);
  host.replaceChildren();
  host.classList.remove("loading");
  renderChartTable(chart, all, points);
  if (!points.length) {
    host.removeAttribute("tabindex");
    host.append(htmlEl("p", "empty", t(chart.empty)));
    return;
  }
  host.tabIndex = 0;
  const w = Math.max(Math.round(host.clientWidth) || 640, 280);
  chart.width = w;
  const first = points[0];
  const last = points[points.length - 1];
  const days = Math.round((last.ms - first.ms) / DAY_MS) + 1;
  const panels = chart.panels.map((panel) => {
    const stacked = panel.series[0].type === "stack";
    const max = points.reduce((top, point) => {
      const values = panel.series.map((s) => point[s.key] || 0);
      return Math.max(top, stacked ? values.reduce((a, b) => a + b, 0) : Math.max(...values));
    }, 0);
    return { ...panel, ticks: chartTicks(max, panel.height > 100 ? 4 : 2) };
  });
  // The widest axis label sets the same left edge for all panels.
  const chars = Math.max(...panels.flatMap((p) => p.ticks.map((v) => fmtTick(v, p.ticks[p.ticks.length - 1]).length)));
  const left = 12 + chars * 6.6;
  const right = 24;
  const band = (w - left - right) / days;
  const xAt = (point) => left + ((point.ms - first.ms) / DAY_MS + 0.5) * band;
  const crosses = [];

  panels.forEach((panel, index) => {
    const head = htmlEl("div", "chart-legend");
    for (const item of panel.series) {
      const entry = htmlEl("span");
      entry.dataset.tip = t(item.help);
      entry.tabIndex = 0;
      entry.setAttribute("aria-describedby", "field-tip");
      entry.append(
        htmlEl("i", `key c-${item.key} ${item.type}`),
        htmlEl("span", "", t(item.label)),
        htmlEl("strong", "", (chart.sum ? points.reduce((sum, point) => sum + (point[item.key] || 0), 0) : last[item.key] || 0).toLocaleString()),
      );
      head.append(entry);
    }
    if (index === 0) {
      const from = chart.sum && days > 1 ? fmtDay(first.ms, { dateStyle: "medium" }) + " – " : "";
      head.append(htmlEl("time", "", from + fmtDay(last.ms, { dateStyle: "medium" })));
    }
    host.append(head);

    const top = 8;
    const bottom = top + panel.height;
    const axis = index === panels.length - 1;
    const h = bottom + (axis ? 24 : 8);
    const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, width: w, height: h, "aria-hidden": "true" });
    const limit = panel.ticks[panel.ticks.length - 1];
    const yAt = (v) => bottom - (panel.height * (v || 0)) / limit;
    for (const value of panel.ticks) {
      const y = Math.round(yAt(value)) + 0.5;
      svg.append(svgEl("line", { x1: left, y1: y, x2: w - right, y2: y, class: value ? "grid" : "base" }));
      const label = svgEl("text", { x: left - 8, y: y + 4, "text-anchor": "end" });
      label.textContent = fmtTick(value, limit);
      svg.append(label);
    }
    const cross = svgEl("line", { y1: top, y2: bottom, class: "cross", visibility: "hidden" });
    svg.append(cross);
    crosses.push(cross);
    const draw = panel.series[0].type === "stack" ? drawStack : drawSeries;
    draw(svg, panel.series, points, xAt, yAt, bottom, band);
    if (axis) {
      const step = Math.max(1, Math.ceil(days / Math.max(1, Math.floor((w - left - right) / 80))));
      const options = days > 400 ? { month: "short", year: "numeric" } : { day: "numeric", month: "short" };
      for (let ms = last.ms; ms >= first.ms; ms -= step * DAY_MS) {
        const label = svgEl("text", { x: xAt({ ms }), y: bottom + 18, "text-anchor": "middle" });
        label.textContent = fmtDay(ms, options);
        svg.append(label);
      }
    }
    host.append(svg);
  });

  const tip = htmlEl("div", "chart-tip");
  tip.hidden = true;
  tip.setAttribute("role", "status");
  host.append(tip);
  let current = -1;

  const hide = () => {
    current = -1;
    tip.hidden = true;
    for (const cross of crosses) cross.setAttribute("visibility", "hidden");
  };
  const show = (index) => {
    if (index === current) return;
    current = index;
    const point = points[index];
    const x = xAt(point);
    for (const cross of crosses) {
      cross.setAttribute("x1", x);
      cross.setAttribute("x2", x);
      cross.setAttribute("visibility", "visible");
    }
    tip.replaceChildren(htmlEl("span", "day", fmtDay(point.ms, { weekday: "short", day: "numeric", month: "short", year: "numeric" })));
    for (const item of all) {
      const row = htmlEl("div");
      row.append(
        htmlEl("i", `key c-${item.key} line`),
        htmlEl("strong", "", (point[item.key] || 0).toLocaleString()),
        htmlEl("span", "", t(item.label)),
      );
      tip.append(row);
    }
    tip.hidden = false;
    const fits = x + 14 + tip.offsetWidth <= host.clientWidth;
    tip.style.left = `${Math.max(0, fits ? x + 14 : x - 14 - tip.offsetWidth)}px`;
  };
  host.onpointermove = (ev) => {
    const x = ev.clientX - host.getBoundingClientRect().left;
    let best = 0;
    points.forEach((point, i) => {
      if (Math.abs(xAt(point) - x) < Math.abs(xAt(points[best]) - x)) best = i;
    });
    show(best);
  };
  host.onpointerleave = hide;
  host.onblur = hide;
  host.onkeydown = (ev) => {
    if (ev.key === "Escape") return hide();
    const move = { ArrowLeft: -1, ArrowRight: 1 }[ev.key];
    if (!move) return;
    ev.preventDefault();
    show(current < 0 ? points.length - 1 : Math.min(points.length - 1, Math.max(0, current + move)));
  };
}

function renderChartTable(chart, series, points) {
  const table = document.getElementById(chart.id + "-table");
  table.hidden = !points.length;
  table.querySelector("tbody").replaceChildren(...[...points].reverse().map((point) => {
    const row = htmlEl("tr");
    row.append(htmlEl("td", "", fmtDay(point.ms, { dateStyle: "medium" })));
    for (const { key } of series) row.append(htmlEl("td", "", (point[key] || 0).toLocaleString()));
    return row;
  }));
}

async function loadChart() {
  const request = ++chartRequest;
  document.getElementById("chart").classList.add("loading");
  let points = [];
  try {
    const url = apiBase ? `${apiBase}?action=history&days=${chartSpan}` : `/api/history?days=${chartSpan}`;
    const res = await fetch(url);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || res.statusText);
    points = data.days || [];
  } catch (err) {
    notice(t("lang_error") + ": " + err.message);
  }
  if (request !== chartRequest) return; // another range was chosen meanwhile
  const today = pointFromRuns(latestRuns);
  if (today && !points.some((point) => point.day === today.day)) points.push(today);
  points.sort((a, b) => a.day < b.day ? -1 : a.day > b.day ? 1 : 0);
  drawChart(HISTORY_CHART, points);
}

/* Attempts of blocked addresses */
let hitsTimer = 0;
let hitsInfo = null;

function setHits(info) {
  hitsInfo = info;
  const box = document.getElementById("hits");
  box.hidden = !info.available;
  drawProtectTab();
  for (const el of document.querySelectorAll("[data-hits]")) el.hidden = (el.dataset.hits === "web") !== info.web;
  if (!info.web) {
    HITS_CHART.panels[0].series = ROUTER_HITS;
    document.getElementById("hits-other").dataset.i18n = "lang_chart_hits";
    setText("hits-other", t("lang_chart_hits"));
  }
  drawHitsTile();
  drawChartKind();
  if (box.hidden) return;
  const status = info.enabled ? (info.running ? "on" : "starting") : "off";
  document.getElementById("hits-dot").className = "protect-dot " + { on: "good", starting: "wait", off: "" }[status];
  setText("hits-status", t("lang_hits_status_" + status));
  setText("hits-detail", t("lang_hits_detail_" + status));
  document.getElementById("hits-on").hidden = info.enabled;
  document.getElementById("hits-off").hidden = !info.enabled;
  drawChart(HITS_CHART, info.days);
}

async function loadHits() {
  const request = ++hitsRequest;
  clearTimeout(hitsTimer);
  let wait = 60000;
  try {
    const info = await api("hits", {}, `days=${chartSpan}`);
    if (request !== hitsRequest) return;
    // Drawing again would hide the values the user is just looking at.
    if (JSON.stringify(info) !== JSON.stringify(hitsInfo)) setHits(info);
    if (!info.available) return;
    if (info.enabled && !info.running) wait = 3000;
  } catch (err) {
    /* DSM or nginx does not answer for a moment */
  }
  if (request === hitsRequest) hitsTimer = setTimeout(loadHits, wait);
}

async function postHits(what) {
  const buttons = document.querySelectorAll("#hits .actions button");
  setText("hits-notice", "");
  for (const btn of buttons) btn.disabled = true;
  try {
    ++hitsRequest; // drops an answer from before the click
    await api("hits", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ do: what }),
    });
  } catch (err) {
    setText("hits-notice", t("lang_error") + ": " + err.message);
  }
  for (const btn of buttons) btn.disabled = false;
  await loadHits();
}

document.getElementById("hits-on").addEventListener("click", () => postHits("on"));
document.getElementById("hits-off").addEventListener("click", () => postHits("off"));

/* Protection of Web Station and the reverse proxy. Shows the real state, not the setting. */
const PROTECT_REASONS = {
  autoblock_off: "autoblock",
  list_empty: "empty",
  nginx_not_running: "nginx",
  dsm_no_answer: "nginx",
  dsm_silent: "nginx",
  shutting_down: "nginx",
  nginx_config_broken: "config",
  db_unreadable: "db",
  allow_list_unreadable: "allow",
  too_slow: "slow",
  too_many_rules: "many",
  not_confirmed: "unconfirmed",
  no_nginx_hook: "unsupported",
  self_test_failed: "test",
  trial_failed: "test",
  trial_wrong_answer: "test",
  list_rejected: "test",
  reload_failed: "test",
};
const PROTECT_DOTS = {
  active: "good",
  pending: "wait",
  starting: "wait",
  paused: "wait",
  disabled: "bad",
  stuck: "bad",
};

let protectInfo = null;
let protectEnd = 0;
let protectTimer = 0;
let protectBusy = false;

function fill(key, values) {
  return Object.entries(values).reduce((text, [name, value]) => text.split(`{${name}}`).join(value), t(key));
}

function protectMs(us) {
  const digits = { minimumFractionDigits: 2, maximumFractionDigits: 2 };
  if (us < 10) return "< " + (0.01).toLocaleString(undefined, digits);
  return (us / 1000).toLocaleString(undefined, digits);
}

function protectReason(code) {
  return fill("lang_protect_reason_" + (PROTECT_REASONS[code] || "other"), { code: code || "?" });
}

function protectLeft() {
  return Math.max(0, Math.round((protectEnd - Date.now()) / 1000));
}

function protectDetail(p) {
  if (p.status === "pending") {
    if (p.active) {
      const left = protectLeft();
      const time = Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0");
      return fill("lang_protect_detail_confirm", { time });
    }
    // "ok" or nothing: the guard has not checked yet
    return PROTECT_REASONS[p.reason] ? protectReason(p.reason) : t("lang_protect_detail_wait");
  }
  if (p.status === "active") return p.checked ? fill("lang_protect_detail_active", { time: fmtTime(p.checked) }) : "";
  if (p.status === "disabled") return protectReason(p.reason) + (p.off_at ? " (" + fmtTime(p.off_at) + ")" : "");
  if (p.status === "paused") return protectReason(p.reason) + " " + t("lang_protect_detail_paused");
  return t("lang_protect_detail_" + p.status);
}

function protectCovered(key, p) {
  return fill(key, { covered: p.covered.toLocaleString(), entries: p.entries.toLocaleString() });
}

function protectWarning(p) {
  const off = p.status === "off" || p.status === "disabled";
  if (!p.guard) return t("lang_protect_warn_guard");
  if (off && !p.autoblock) return t("lang_protect_reason_autoblock");
  if (off && p.client_state === "blocked") return fill("lang_protect_warn_blocked", { ip: p.client });
  if (p.active && p.covered < p.entries) {
    return protectCovered("lang_protect_warn_short", p);
  }
  if (p.active && protectUsage(p) >= 80) return t("lang_protect_warn_limit");
  return "";
}

/* What the user should see at the top of the page: the protection is wanted, but
   missing or incomplete. Nothing is shown if the user has turned it off. */
function protectAlert(p) {
  if (!p || !p.available) return null;
  if (p.status === "off") return null;
  if (p.status === "pending" && p.guard) {
    return p.active ? { title: "confirm", text: t("lang_protect_alert_confirm_text") } : null;
  }
  if (p.status === "disabled") return { bad: true, hide: true, title: "disabled", text: protectReason(p.reason) };
  if (p.status === "stuck") return { bad: true, title: "stuck", text: t("lang_protect_detail_stuck") };
  if (!p.guard) return { bad: true, title: "guard", text: t("lang_protect_warn_guard") };
  if (p.status === "paused") return { bad: true, title: "paused", text: protectDetail(p) };
  if (p.active && p.covered < p.entries) return { title: "short", text: protectCovered("lang_protect_alert_covered", p) };
  return null;
}

function drawProtectAlert() {
  const a = protectAlert(protectInfo);
  const box = document.getElementById("protect-alert");
  box.classList.toggle("bad", !!(a && a.bad));
  setText("protect-alert-title", a ? t("lang_protect_alert_" + a.title) : "");
  setText("protect-alert-text", a ? a.text : "");
  document.getElementById("protect-alert-show").hidden = tabOpen("protect");
  document.getElementById("protect-alert-hide").hidden = !(a && a.hide);
  document.getElementById("protect-alert-hide").disabled = protectBusy;
  // The tab itself shows the same, only a message to dismiss stays.
  box.hidden = !a || (tabOpen("protect") && !a.hide);
  markTab("protect", a ? (a.bad ? "mark bad" : "mark") : "");
}

function protectUsage(p) {
  const rules = p.max_rules > 0 ? p.rules / p.max_rules : 0;
  const cost = p.max_cost_us > 0 && p.cost_us > 0 ? p.cost_us / p.max_cost_us : 0;
  return Math.min(100, Math.ceil(Math.max(rules, cost) * 100));
}

function setText(id, text) {
  const el = document.getElementById(id);
  if (el.textContent !== text) el.textContent = text;
}

function drawProtect() {
  drawProtectAlert();
  drawProtectTile();
  const p = protectInfo;
  const box = document.getElementById("protect");
  box.hidden = !(p && p.available);
  if (box.hidden) return;
  const off = p.status === "off" || p.status === "disabled";
  document.getElementById("protect-dot").className = "protect-dot " + (PROTECT_DOTS[p.status] || "");
  setText("protect-status", t("lang_protect_status_" + (p.status === "pending" && p.active ? "confirm" : p.status)));
  setText("protect-detail", protectDetail(p));
  document.getElementById("protect-check").hidden = !(p.status === "pending" && p.active);
  const limit = document.getElementById("protect-limit");
  limit.hidden = !p.active;
  if (p.active) {
    const percent = protectUsage(p);
    document.getElementById("protect-meter").value = percent;
    setText("protect-usage", fill(p.cost_us < 0 ? "lang_protect_usage_rules" : "lang_protect_usage", {
      rules: p.rules.toLocaleString(),
      max_rules: p.max_rules.toLocaleString(),
      cost: protectMs(p.cost_us),
      max_cost: protectMs(p.max_cost_us),
      percent,
    }));
  }
  const warning = protectWarning(p);
  const warn = document.getElementById("protect-warn");
  warn.hidden = !warning;
  setText("protect-warn", warning);
  const on = document.getElementById("protect-on");
  const confirmBtn = document.getElementById("protect-confirm");
  const offBtn = document.getElementById("protect-off");
  on.hidden = !off;
  on.disabled = protectBusy || !p.guard || !p.autoblock;
  confirmBtn.hidden = p.status !== "pending";
  confirmBtn.disabled = protectBusy || !p.active || protectLeft() === 0;
  offBtn.hidden = off;
  offBtn.disabled = protectBusy;
}

function setProtect(p) {
  protectInfo = p;
  protectEnd = Date.now() + (p.remaining || 0) * 1000;
  drawProtect();
}

async function loadProtect() {
  clearTimeout(protectTimer);
  let wait = 30000;
  try {
    const p = await api("protection");
    // An answer from before a click would show the old state again.
    if (!protectBusy) setProtect(p);
    if (!p.available) return;
    if (p.status === "pending") wait = 2000;
    else if (p.status === "starting" || p.status === "stuck") wait = 10000;
  } catch (err) {
    /* DSM or nginx does not answer for a moment */
  }
  clearTimeout(protectTimer);
  protectTimer = setTimeout(loadProtect, wait);
}

async function postProtect(what) {
  protectBusy = true;
  setText("protect-notice", "");
  drawProtect();
  try {
    const p = await api("protection", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ do: what }),
    });
    setProtect(p);
  } catch (err) {
    const texts = {
      guard_missing: "lang_protect_warn_guard",
      autoblock_off: "lang_protect_reason_autoblock",
      not_active: "lang_protect_detail_wait",
      not_pending: "lang_protect_reason_unconfirmed",
    };
    if (err.message !== "already_on") {
      setText("protect-notice", texts[err.message] ? t(texts[err.message]) : t("lang_error") + ": " + err.message);
    }
  } finally {
    protectBusy = false;
    drawProtect();
    loadProtect();
  }
}

document.getElementById("protect-on").addEventListener("click", () => {
  const p = protectInfo;
  if (p.client_state === "blocked" && !confirm(fill("lang_protect_ask_blocked", { ip: p.client }))) return;
  postProtect("on");
});
document.getElementById("protect-confirm").addEventListener("click", () => postProtect("confirm"));
document.getElementById("protect-off").addEventListener("click", () => postProtect("off"));
document.getElementById("protect-alert-show").addEventListener("click", () => {
  openTab("protect");
  document.getElementById("open-protect").focus();
});
// Forgets the reason, so the state becomes a plain "off".
document.getElementById("protect-alert-hide").addEventListener("click", () => postProtect("off"));
setInterval(() => {
  if (protectInfo && protectInfo.status === "pending") drawProtect();
}, 1000);

let statusKey = "";
let lastRunning = false;
let scheduler = null; // unknown until the first answer
let refreshing = false;

function newestRunId() {
  return latestRuns.reduce((id, run) => Math.max(id, run.id), 0);
}

async function refreshAfterRun() {
  const [stats, backups] = await Promise.all([
    api("stats"),
    api("backups"),
  ]);
  latestRuns = stats.runs || [];
  lastDay = stats.last_day || null;
  renderRuns(latestRuns);
  renderBackups(backups.slots);
  drawRunTiles();
  await loadChart();
}

async function refreshStatus() {
  const st = await api("status");
  const status = document.getElementById("status");
  const progress = document.getElementById("run-progress");
  const running = !!st.running;
  const key = (running ? "1" : "0") + (st.scheduler ? "1" : "0");
  if (key !== statusKey) {
    statusKey = key;
    status.replaceChildren();
    const bits = [];
    if (running) bits.push(document.createTextNode(t("lang_running")));
    const sched = document.createElement("span");
    sched.textContent = st.scheduler ? t("lang_scheduler_on") : t("lang_scheduler_off");
    if (st.scheduler && !running) sched.className = "live";
    bits.push(sched);
    bits.forEach((bit, i) => {
      if (i) status.append(" · ");
      status.append(bit);
    });
  }
  if (progress) {
    progress.classList.toggle("active", running);
    progress.setAttribute("aria-hidden", running ? "false" : "true");
  }
  const changed = lastRunning !== running;
  const switched = scheduler !== !!st.scheduler;
  lastRunning = running;
  scheduler = !!st.scheduler;
  if (switched) {
    const btn = document.getElementById("schedule");
    btn.dataset.i18n = scheduler ? "lang_schedule_stop" : "lang_schedule_start";
    btn.textContent = t(btn.dataset.i18n);
    // The more likely next step is the prominent one.
    btn.classList.toggle("ghost", scheduler);
    document.getElementById("run").classList.toggle("ghost", !scheduler);
  }
  document.getElementById("run").disabled = running;
  if (changed || switched) drawRunTiles();
  // Browsers slow down hidden tabs, so a short run can go unnoticed. Its number tells.
  const missed = st.last_run !== undefined && st.last_run !== newestRunId();
  if ((changed && !running) || (missed && !refreshing)) {
    refreshing = true;
    refreshAfterRun().catch(() => {}).finally(() => { refreshing = false; });
  }
  return running;
}

/* discard: also throw away changes in the form that are not saved yet */
async function refresh(discard) {
  const [settings, stats, backups, legacy, telemetry] = await Promise.all([
    api("settings"),
    api("stats"),
    api("backups"),
    api("legacy-task").catch(() => ({ tasks: [] })),
    api("telemetry").catch(() => null),
  ]);
  if (discard || !formChanged()) {
    fillForm(settings);
    savedForm = JSON.stringify(readForm());
  }
  drawUnsaved();
  latestRuns = stats.runs || [];
  lastDay = stats.last_day || null;
  renderRuns(latestRuns);
  renderBackups(backups.slots);
  drawRunTiles();
  showLegacyTask(legacy);
  if (telemetry) renderWorks(telemetry);
  loadProtect();
  loadHits();
  await loadChart();
  await refreshStatus();
}

document.getElementById("settings").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const data = readForm();
  const sent = JSON.stringify(data);
  // Ask only when the value changes to 0, not on every later save.
  if (keepsForever(data) && !(savedForm && keepsForever(JSON.parse(savedForm)))
    && !confirm(t("lang_forever_ask") + "\n\n" + t("lang_forever_warn"))) {
    document.getElementById("settings").elements.delete_ip_after.focus();
    return;
  }
  try {
    await api("settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: sent,
    });
    savedForm = sent;
    drawUnsaved();
    notice(t("lang_saved"));
    await refreshStatus();
  } catch (err) {
    notice(t("lang_error") + ": " + err.message);
  }
});

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function watchRun() {
  let saw = false;
  for (let i = 0; i < 240; i++) {
    const running = await refreshStatus();
    if (running) saw = true;
    if (saw && !running) {
      notice("");
      await refresh();
      return;
    }
    if (!saw && i >= 4) {
      notice("");
      await refresh();
      return;
    }
    await sleep(500);
  }
}

document.getElementById("run").addEventListener("click", async () => {
  try {
    await api("run", { method: "POST" });
    notice(t("lang_run_started"));
    await watchRun();
  } catch (err) {
    if (err.status === 409) {
      notice(t("lang_run_busy"));
      await watchRun();
    } else {
      notice(t("lang_error") + ": " + err.message);
    }
  }
});

document.getElementById("schedule").addEventListener("click", async () => {
  const btn = document.getElementById("schedule");
  const value = scheduler ? "0" : "1";
  btn.disabled = true;
  try {
    // Only this setting changes, unsaved changes in the form stay unsaved.
    await api("settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...(await api("settings")), scheduler_enabled: value }),
    });
    document.querySelector("[name=scheduler_enabled]").checked = value === "1";
    savedForm = JSON.stringify({ ...JSON.parse(savedForm), scheduler_enabled: value });
    drawUnsaved();
    await refreshStatus();
    if (value === "1") {
      notice(t("lang_schedule_started"));
      await watchRun(); // the first import starts at once
    }
  } catch (err) {
    notice(t("lang_error") + ": " + err.message);
  } finally {
    btn.disabled = false;
  }
});

/* New features, shown once after an update */
async function showNews() {
  const info = await api("news");
  const box = document.getElementById("news");
  if (info.show && box.showModal) box.showModal();
}

document.getElementById("news").addEventListener("close", () => {
  api("news", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }).catch(() => {});
});
document.getElementById("news-close").addEventListener("click", () => document.getElementById("news").close());
document.getElementById("news-show").addEventListener("click", () => {
  document.getElementById("news").close();
  openTab("protect");
});

function setLogVisible(visible) {
  const log = document.getElementById("log");
  const btn = document.getElementById("showlog");
  log.hidden = !visible;
  btn.dataset.i18n = visible ? "lang_buttonloghide" : "lang_buttonlog";
  btn.textContent = t(btn.dataset.i18n);
}

document.getElementById("showlog").addEventListener("click", async () => {
  const log = document.getElementById("log");
  if (!log.hidden) {
    setLogVisible(false);
    return;
  }
  const data = await api("log");
  log.textContent = data.text || t("lang_log_empty");
  setLogVisible(true);
});

document.getElementById("clearlog").addEventListener("click", async () => {
  await api("log", { method: "POST" });
  const log = document.getElementById("log");
  log.textContent = t("lang_log_empty");
  setLogVisible(true);
});

document.getElementById("restore").addEventListener("click", async () => {
  const slot = document.getElementById("backups").value;
  if (!slot) return;
  if (!confirm(t("lang_backup_confirm"))) return;
  try {
    await api("restore", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot }) });
    notice(t("lang_saved"));
    await refresh();
  } catch (err) {
    notice(t("lang_error") + ": " + err.message);
  }
});

document.getElementById("clearblock").addEventListener("click", async () => {
  if (!confirm(t("lang_clear_confirm"))) return;
  try {
    const data = await api("clear", { method: "POST" });
    let text = t("lang_cleared");
    if (typeof data.removed === "number") text += " (" + data.removed.toLocaleString() + ")";
    notice(text);
    await refresh();
  } catch (err) {
    if (err.status === 409) {
      notice(t("lang_run_busy"));
      await watchRun();
    } else {
      notice(t("lang_error") + ": " + err.message);
    }
  }
});

document.getElementById("works-yes").addEventListener("click", () => postWorks({ works: "1" }, "1"));
document.getElementById("works-no").addEventListener("click", () => postWorks({ works: "0" }, "0"));
document.getElementById("works-later").addEventListener("click", () => postWorks({ defer: true }, ""));
document.getElementById("works-set-yes").addEventListener("click", () => postWorks({ works: "1" }, "1"));
document.getElementById("works-set-no").addEventListener("click", () => postWorks({ works: "0" }, "0"));

document.getElementById("reload").addEventListener("click", async () => {
  const btn = document.getElementById("reload");
  btn.disabled = true;
  btn.classList.add("spin");
  try {
    await refresh(tabOpen("settings"));
  } catch (err) {
    notice(t("lang_error") + ": " + err.message);
  } finally {
    btn.classList.remove("spin");
    btn.disabled = false;
  }
});

for (const chart of [HISTORY_CHART, HITS_CHART]) {
  const host = document.getElementById(chart.id);
  // In the next frame, because drawing changes the size that is being observed.
  new ResizeObserver(() => requestAnimationFrame(fitCharts)).observe(host);
}

document.getElementById("interval-range").addEventListener("input", (ev) => {
  setIntervalMinutes(INTERVALS[Number(ev.target.value)]);
});

for (const typ of BLOCKLIST_TYPES) {
  const label = document.createElement("label");
  const box = document.createElement("input");
  box.type = "checkbox";
  box.value = typ;
  label.append(box, typ);
  document.getElementById("types-menu").append(label);
}
setTypes("all");

document.getElementById("types-menu").addEventListener("change", () => {
  const typ = readTypes();
  const source = document.querySelector("[name=source_url]");
  const current = source.value.trim();
  if (!current || /^https:\/\/lists\.blocklist\.de\/lists\/([a-z]+\.txt)?$/.test(current)) {
    source.value = blocklistURL(typ);
  }
});

document.querySelector("[name=source_url]").addEventListener("change", (ev) => {
  const typ = typeFromURL(ev.target.value);
  if (typ) setTypes(typ);
});

document.getElementById("types-toggle").addEventListener("click", () => {
  openTypes(document.getElementById("types-menu").hidden);
});

document.getElementById("types").addEventListener("keydown", (ev) => {
  if (ev.key !== "Escape") return;
  openTypes(false);
  document.getElementById("types-toggle").focus();
});

for (const name of ["pointerdown", "focusin"]) {
  document.addEventListener(name, (ev) => {
    if (!document.getElementById("types").contains(ev.target)) openTypes(false);
  });
}

for (const name of ["input", "change"]) {
  document.getElementById("settings").addEventListener(name, drawUnsaved);
}

(async function boot() {
  try {
    const pack = await api("i18n");
    Object.assign(I18N, pack.strings || {});
    applyI18n();
    bindFieldTips();
    const support = document.getElementById("support");
    if (support) support.href = apiBase ? `${apiBase}?action=support` : "/api/support";
    const deny = document.querySelector("[name=deny]");
    if (deny && deny.options.length > 1) {
      deny.options[0].textContent = t("lang_deny_black");
      deny.options[1].textContent = t("lang_deny_white");
    }
    await refresh();
    showNews().catch(() => {});
    setInterval(() => {
      refreshStatus().catch(() => {});
    }, 1000);
  } catch (err) {
    notice(String(err.message || err));
  }
})();
