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
  document.querySelectorAll("[data-i18n-title]").forEach((el) => {
    const text = t(el.dataset.i18nTitle);
    el.title = text;
    el.setAttribute("aria-label", text);
  });
  document.querySelectorAll("[data-help]").forEach((el) => {
    const text = t(el.dataset.help);
    el.dataset.tip = text;
    el.setAttribute("aria-label", text);
  });
  document.title = t("lang_app_title");
  fillWorksAsk(telemetryInfo);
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
    const btn = ev.target.closest && ev.target.closest("button.info");
    if (btn) placeFieldTip(btn);
    else hideFieldTip();
  });
  document.addEventListener("focusin", (ev) => {
    const btn = ev.target.closest && ev.target.closest("button.info");
    if (btn) placeFieldTip(btn);
  });
  document.addEventListener("focusout", (ev) => {
    const btn = ev.target.closest && ev.target.closest("button.info");
    if (btn) hideFieldTip();
  });
  window.addEventListener("scroll", hideFieldTip, true);
}

async function api(action, opts) {
  let url = apiBase ? `${apiBase}?action=${encodeURIComponent(action)}` : `/api/${action}`;
  url += (url.includes("?") ? "&" : "?") + "_=" + Date.now();
  const res = await fetch(url, Object.assign({ cache: "no-store" }, opts));
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || res.statusText);
    err.status = res.status;
    throw err;
  }
  return data;
}

function notice(text) {
  document.getElementById("notice").replaceChildren(document.createTextNode(text));
}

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

const CHART_SPANS = [7, 30, 90, 365, 0];

function chartSpan() {
  const index = Number(document.getElementById("chart-span").value);
  const span = CHART_SPANS[index];
  return span === undefined ? 30 : span;
}

function setChartLabel(span) {
  document.getElementById("chart-span-label").textContent = span
    ? `${span} ${t("lang_chart_days")}`
    : t("lang_chart_all");
}

let latestRuns = [];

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

let chartPoints = [];
let chartWidth = 0;

function drawChart(points) {
  chartPoints = points || [];
  const host = document.getElementById("chart");
  host.replaceChildren();
  if (!points || !points.length) {
    const p = document.createElement("p");
    p.className = "empty";
    p.textContent = t("lang_chart_empty");
    host.append(p);
    return;
  }
  const w = Math.max(Math.round(host.clientWidth) || 640, 320);
  chartWidth = w;
  const h = 240;
  const left = 52;
  const right = 12;
  const top = 16;
  const bottom = 46;
  const plotW = w - left - right;
  const plotH = h - top - bottom;
  let max = 1;
  for (const point of points) {
    max = Math.max(max, point.total || 0, point.online || 0, point.added || 0);
  }
  const xAt = (i) => left + (points.length === 1 ? plotW / 2 : (plotW * i) / (points.length - 1));
  const yAt = (v) => top + plotH - (plotH * v) / max;
  const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, width: w, height: h, role: "img" });
  svg.append(svgEl("line", { x1: left, y1: top, x2: left, y2: top + plotH, stroke: "#d5deea" }));
  svg.append(svgEl("line", { x1: left, y1: top + plotH, x2: left + plotW, y2: top + plotH, stroke: "#d5deea" }));
  for (const frac of [0, 0.5, 1]) {
    const value = Math.round(max * frac);
    const y = yAt(value);
    svg.append(svgEl("line", { x1: left, y1: y, x2: left + plotW, y2: y, stroke: "#eef2f7" }));
    const label = svgEl("text", { x: left - 6, y: y + 4, "text-anchor": "end", fill: "#5c6b80", "font-size": "11" });
    label.textContent = value.toLocaleString();
    svg.append(label);
  }
  const series = [
    { key: "total", color: "#154889", name: t("lang_chart_total") },
    { key: "online", color: "#0f766e", name: t("lang_chart_online") },
    { key: "added", color: "#d97706", name: t("lang_chart_added") },
  ];
  for (const item of series) {
    const coords = points.map((point, i) => `${xAt(i)},${yAt(point[item.key] || 0)}`).join(" ");
    svg.append(svgEl("polyline", { points: coords, fill: "none", stroke: item.color, "stroke-width": "2" }));
    if (points.length > 120) continue;
    const radius = points.length === 1 ? 6 : 3;
    points.forEach((point, i) => {
      svg.append(svgEl("circle", { cx: xAt(i), cy: yAt(point[item.key] || 0), r: radius, fill: item.color }));
    });
  }
  const step = Math.max(1, Math.ceil(points.length / 6));
  const showYear = points[0].day.slice(0, 4) !== points[points.length - 1].day.slice(0, 4);
  points.forEach((point, i) => {
    if (i % step !== 0 && i !== points.length - 1) return;
    const label = svgEl("text", { x: xAt(i), y: top + plotH + 16, "text-anchor": "middle", fill: "#5c6b80", "font-size": "11" });
    label.textContent = showYear ? point.day.slice(2) : point.day.slice(5);
    svg.append(label);
  });
  series.forEach((item, i) => {
    const x = left + i * 150;
    const y = h - 12;
    svg.append(svgEl("line", { x1: x, y1: y - 4, x2: x + 16, y2: y - 4, stroke: item.color, "stroke-width": "3" }));
    const label = svgEl("text", { x: x + 20, y: y, fill: "#142033", "font-size": "12" });
    label.textContent = item.name;
    svg.append(label);
  });
  const tip = document.createElement("div");
  tip.className = "chart-tip";
  tip.hidden = true;
  host.append(svg, tip);
  const nearest = (x) => {
    let best = 0;
    let bestDist = Infinity;
    for (let i = 0; i < points.length; i++) {
      const dist = Math.abs(xAt(i) - x);
      if (dist < bestDist) {
        bestDist = dist;
        best = i;
      }
    }
    return best;
  };
  svg.addEventListener("mousemove", (ev) => {
    const rect = svg.getBoundingClientRect();
    const x = ((ev.clientX - rect.left) / rect.width) * w;
    const y = ((ev.clientY - rect.top) / rect.height) * h;
    if (x < left || x > left + plotW || y < top || y > top + plotH) {
      tip.hidden = true;
      return;
    }
    const point = points[nearest(x)];
    tip.replaceChildren();
    const title = document.createElement("strong");
    title.textContent = point.day;
    tip.append(title);
    for (const item of series) {
      const row = document.createElement("div");
      const swatch = document.createElement("i");
      swatch.style.background = item.color;
      const label = document.createElement("span");
      label.textContent = `${item.name} ${(point[item.key] || 0).toLocaleString()}`;
      row.append(swatch, label);
      tip.append(row);
    }
    tip.hidden = false;
    const hostRect = host.getBoundingClientRect();
    let leftPx = ev.clientX - hostRect.left + 14;
    let topPx = ev.clientY - hostRect.top + 14;
    tip.style.left = "0px";
    tip.style.top = "0px";
    if (leftPx + tip.offsetWidth > host.clientWidth) leftPx = ev.clientX - hostRect.left - tip.offsetWidth - 10;
    if (topPx + tip.offsetHeight > host.clientHeight) topPx = ev.clientY - hostRect.top - tip.offsetHeight - 10;
    tip.style.left = `${Math.max(4, leftPx)}px`;
    tip.style.top = `${Math.max(4, topPx)}px`;
  });
  svg.addEventListener("mouseleave", () => {
    tip.hidden = true;
  });
}

async function loadChart() {
  const span = chartSpan();
  setChartLabel(span);
  let points = [];
  try {
    const url = apiBase ? `${apiBase}?action=history&days=${span}` : `/api/history?days=${span}`;
    const res = await fetch(url);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || res.statusText);
    points = data.days || [];
  } catch (err) {
    notice(t("lang_error") + ": " + err.message);
  }
  const today = pointFromRuns(latestRuns);
  if (today && !points.some((point) => point.day === today.day)) points.push(today);
  points.sort((a, b) => a.day < b.day ? -1 : a.day > b.day ? 1 : 0);
  drawChart(points);
}

/* Protection of Web Station and the reverse proxy. Shows the real state, not the setting. */
const PROTECT_REASONS = {
  autoblock_off: "autoblock",
  list_empty: "empty",
  nginx_not_running: "nginx",
  dsm_no_answer: "nginx",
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

function protectWarning(p) {
  const off = p.status === "off" || p.status === "disabled";
  if (!p.guard) return t("lang_protect_warn_guard");
  if (off && !p.autoblock) return t("lang_protect_reason_autoblock");
  if (off && p.client_state === "blocked") return fill("lang_protect_warn_blocked", { ip: p.client });
  if (p.active && protectUsage(p) >= 80) return t("lang_protect_warn_limit");
  return "";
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
  const p = protectInfo;
  const box = document.getElementById("protect");
  box.hidden = !(p && p.available);
  if (box.hidden) return;
  const off = p.status === "off" || p.status === "disabled";
  document.getElementById("protect-dot").className = "protect-dot " + (PROTECT_DOTS[p.status] || "");
  setText("protect-status", t("lang_protect_status_" + (p.status === "pending" && p.active ? "confirm" : p.status)));
  setText("protect-detail", protectDetail(p));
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
setInterval(() => {
  if (protectInfo && protectInfo.status === "pending") drawProtect();
}, 1000);

let statusKey = "";
let lastRunning = false;

async function refreshAfterRun() {
  const [stats, backups] = await Promise.all([
    api("stats"),
    api("backups"),
  ]);
  latestRuns = stats.runs || [];
  renderRuns(latestRuns);
  renderBackups(backups.slots);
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
  if (lastRunning && !running) refreshAfterRun().catch(() => {});
  lastRunning = running;
  return running;
}

async function refresh() {
  const [settings, stats, backups, legacy, telemetry] = await Promise.all([
    api("settings"),
    api("stats"),
    api("backups"),
    api("legacy-task").catch(() => ({ tasks: [] })),
    api("telemetry").catch(() => null),
  ]);
  fillForm(settings);
  latestRuns = stats.runs || [];
  renderRuns(latestRuns);
  renderBackups(backups.slots);
  showLegacyTask(legacy);
  if (telemetry) renderWorks(telemetry);
  loadProtect();
  await loadChart();
  await refreshStatus();
}

document.getElementById("settings").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try {
    await api("settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(readForm()),
    });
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
    await refresh();
  } catch (err) {
    notice(t("lang_error") + ": " + err.message);
  } finally {
    btn.classList.remove("spin");
    btn.disabled = false;
  }
});

document.getElementById("chart-span").addEventListener("input", () => {
  setChartLabel(chartSpan());
  loadChart();
});

{
  const host = document.getElementById("chart");
  new ResizeObserver(() => {
    const w = Math.round(host.clientWidth);
    if (!chartPoints.length || w === chartWidth) return;
    drawChart(chartPoints);
  }).observe(host);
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
    setInterval(() => {
      refreshStatus().catch(() => {});
    }, 1000);
  } catch (err) {
    notice(String(err.message || err));
  }
})();
