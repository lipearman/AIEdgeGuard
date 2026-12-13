"use strict";

const byId = (id) => document.getElementById(id);
const api = new URL("api/v1/gateway-flow/", location.href);
const layerNames = { http: "HTTP-WAF", ids: "Network-IDS", edr: "Host-EDR" };
const layers = Object.keys(layerNames);
const outcomes = {
  forwarded: { label: "Forwarded", tone: "green" },
  response: { label: "HTTP response", tone: "cyan" },
  upstream_error: { label: "Upstream error", tone: "amber", icon: "alert" },
  unverified: { label: "HTTP 403", tone: "amber" },
  waf_block: { label: "WAF blocked", tone: "rose", icon: "waf" },
  waf_alert: { label: "WAF alert", tone: "amber", icon: "alert" },
  ids: { label: "Alert detected", tone: "amber", icon: "alert" },
  edr: { label: "Alert detected", tone: "amber", icon: "alert" },
};
const streams = new Map();
const records = new Map(layers.map((layer) => [layer, new Map()]));
const logs = byId("logs");
const eventScroll = logs.closest(".event-scroll");
const filterButtons = [...byId("eventFilters").querySelectorAll("button")];
const svgNS = "http://www.w3.org/2000/svg";
let layerFilter = "all";
const utc = new Intl.DateTimeFormat("en-GB", {
  timeStyle: "medium",
  timeZone: "UTC",
});
const numbers = new Intl.NumberFormat();

function renderLogs() {
  const selected = layerFilter === "all" ? layers : [layerFilter];
  const rows = selected
    .flatMap((layer) => [...records.get(layer).values()].map((row) => ({ ...row, layer })))
    .sort((first, second) => second.time - first.time)
    .slice(0, 24);
  const previousScroll = eventScroll.scrollTop;
  if (!rows.length) {
    const row = document.createElement("tr");
    const note = row.insertCell();
    note.className = "empty";
    note.colSpan = 3;
    const connected = selected.every((layer) => streams.get(layer)?.state === "online");
    note.textContent = connected ? "No retained events." : "Waiting for telemetry…";
    logs.replaceChildren(row);
    return;
  }
  const nodes = rows.map(({ record, time, layer }) => {
    const type = outcomes[record.outcome];
    const row = document.createElement("tr");
    const timestamp = document.createElement("time");
    const label = document.createElement("strong");
    const detail = document.createElement("small");
    timestamp.dateTime = new Date(time).toISOString();
    timestamp.title = record.time_basis;
    timestamp.textContent = utc.format(time);
    label.className = `outcome ${type.tone}`;
    if (type.icon) {
      const icon = document.createElementNS(svgNS, "svg");
      const use = document.createElementNS(svgNS, "use");
      icon.setAttribute("class", "icon");
      icon.setAttribute("aria-hidden", "true");
      use.setAttribute("href", `#icon-${type.icon}`);
      icon.append(use);
      label.append(icon);
    }
    label.append(type.label);
    if (record.collection === "requests") {
      const method = record.title?.split(" ", 1)[0];
      detail.textContent = [method, record.status, record.target].filter(Boolean).join(" · ");
    } else {
      detail.textContent = [record.title, record.target].filter(Boolean).join(" · ");
    }
    row.insertCell().append(timestamp);
    row.insertCell().textContent = layerNames[layer];
    row.insertCell().append(label, detail);
    return row;
  });
  logs.replaceChildren(...nodes);
  eventScroll.scrollTop = previousScroll;
}

for (const button of filterButtons) {
  button.addEventListener("click", () => {
    layerFilter = button.dataset.layer;
    for (const item of filterButtons) {
      item.setAttribute("aria-pressed", String(item === button));
    }
    eventScroll.scrollTop = 0;
    renderLogs();
  });
}

// Keep the original dash effect on the large illustration.
const frameObserver = new ResizeObserver((entries) => {
  for (const { target } of entries) {
    const width = target.clientWidth;
    const height = target.clientHeight;
    const track = target.querySelector(".frame-track");
    track.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const radius = window.getComputedStyle(target).borderTopLeftRadius;
    for (const edge of track.children) {
      edge.setAttribute("width", Math.max(0, width - 5));
      edge.setAttribute("height", Math.max(0, height - 5));
      edge.setAttribute("rx", radius);
    }
  }
});
for (const frame of document.querySelectorAll(".arena.trace-frame")) {
  const track = document.createElementNS(svgNS, "svg");
  track.setAttribute("class", "frame-track");
  track.setAttribute("aria-hidden", "true");
  track.setAttribute("preserveAspectRatio", "none");
  for (const part of ["tail", "streak", "head"]) {
    const edge = document.createElementNS(svgNS, "rect");
    for (const name of ["x", "y"]) edge.setAttribute(name, "2.5");
    edge.setAttribute("pathLength", "100");
    edge.setAttribute("class", `frame-${part}`);
    track.append(edge);
  }
  frame.append(track);
  frameObserver.observe(frame);
}

// Run a light streak along the same chamfered path as the visible panel border.
const borderMotion = matchMedia("(prefers-reduced-motion: reduce)");
const panelTraces = new Map();
const visiblePanels = new Set();
let borderFrame = 0;

function drawPanelTraces(now) {
  const period = borderMotion.matches ? 5800 : 3000;
  for (const panel of visiblePanels) {
    const { track, trail, length, offset } = panelTraces.get(panel);
    if (!length) continue;
    const progress = ((now - offset) % period + period) % period / period;
    trail.setAttribute("stroke-dashoffset", -progress * length);
    track.classList.add("is-running");
  }
  borderFrame = requestAnimationFrame(drawPanelTraces);
}

function syncPanelTraces() {
  if (visiblePanels.size && !document.hidden) {
    if (!borderFrame) borderFrame = requestAnimationFrame(drawPanelTraces);
  } else {
    cancelAnimationFrame(borderFrame);
    borderFrame = 0;
  }
}

const panelVisibility = new IntersectionObserver((entries) => {
  for (const { target, isIntersecting } of entries) {
    if (isIntersecting) {
      const trace = panelTraces.get(target);
      trace.offset = performance.now() - trace.phase;
      visiblePanels.add(target);
    } else {
      visiblePanels.delete(target);
      panelTraces.get(target).track.classList.remove("is-running");
    }
  }
  syncPanelTraces();
});
const panelSize = new ResizeObserver((entries) => {
  for (const { target } of entries) {
    const trace = panelTraces.get(target);
    const { track, outline, corners, trail } = trace;
    const width = target.clientWidth;
    const height = target.clientHeight;
    track.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const inset = 1;
    const right = width - inset;
    const bottom = height - inset;
    const cut = parseFloat(getComputedStyle(target).getPropertyValue("--corner-cut"));
    const tip = 14;
    const d = `M${inset + cut},${inset} H${right - cut} L${right},${inset + cut}
      V${bottom - cut} L${right - cut},${bottom} H${inset + cut}
      L${inset},${bottom - cut} V${inset + cut} Z`;
    outline.setAttribute("d", d);
    corners.setAttribute("d", `
      M${inset},${inset + cut + tip} V${inset + cut} L${inset + cut},${inset} H${inset + cut + tip}
      M${right - cut - tip},${inset} H${right - cut} L${right},${inset + cut} V${inset + cut + tip}
      M${right},${bottom - cut - tip} V${bottom - cut} L${right - cut},${bottom} H${right - cut - tip}
      M${inset + cut + tip},${bottom} H${inset + cut} L${inset},${bottom - cut} V${bottom - cut - tip}`);
    trail.setAttribute("d", d);
    trace.length = outline.getTotalLength();
    const streak = Math.min(84, trace.length * 0.12);
    trail.setAttribute("stroke-dasharray", `${streak} ${trace.length - streak}`);
  }
});
for (const [index, panel] of [...document.querySelectorAll(".panel.trace-frame")].entries()) {
  const track = document.createElementNS(svgNS, "svg");
  const outline = document.createElementNS(svgNS, "path");
  const corners = document.createElementNS(svgNS, "path");
  const trail = document.createElementNS(svgNS, "path");
  track.setAttribute("class", "panel-trace");
  track.setAttribute("aria-hidden", "true");
  outline.setAttribute("class", "panel-outline");
  corners.setAttribute("class", "panel-corners");
  trail.setAttribute("class", "panel-streak");
  track.append(outline, corners, trail);
  panel.append(track);
  panelTraces.set(panel, { track, outline, corners, trail, length: 0, offset: 0, phase: index * 1100 });
  panelVisibility.observe(panel);
  panelSize.observe(panel);
}
document.addEventListener("visibilitychange", syncPanelTraces);

let logFrame = 0;
function scheduleLogs() {
  if (logFrame) return;
  logFrame = requestAnimationFrame(() => {
    logFrame = 0;
    renderLogs();
  });
}

function renderConnection() {
  const online = layers.filter((layer) => streams.get(layer)?.state === "online").length;
  const reconnecting = layers.some((layer) => streams.get(layer)?.state === "reconnecting");
  const state = byId("connection");
  state.dataset.state = online === layers.length ? "online" : "pending";
  byId("connectionLabel").textContent = online === layers.length ? "LIVE TELEMETRY"
    : online ? "PARTIAL TELEMETRY" : reconnecting ? "RECONNECTING" : "CONNECTING";
}

function receive(layer, message, historical) {
  let batch;
  try {
    batch = JSON.parse(message.data);
  } catch {
    return;
  }
  if (!Array.isArray(batch)) return;
  const buffer = records.get(layer);
  if (historical) buffer.clear();
  for (const record of batch.slice().reverse()) {
    const time = Date.parse(record?.time);
    if (!Object.hasOwn(outcomes, record?.outcome) || !Number.isFinite(time)) continue;
    const key = `${record.collection}:${record.id}`;
    buffer.set(key, { record, time });
  }
  while (buffer.size > 24) {
    buffer.delete(buffer.keys().next().value);
  }
  scheduleLogs();
  scheduleSummary();
}

function connect(layer) {
  const source = new EventSource(new URL(`live/${layer}`, api));
  const stream = { source, state: "connecting" };
  streams.set(layer, stream);
  source.addEventListener("snapshot", (event) => {
    stream.state = "online";
    renderConnection();
    receive(layer, event, true);
  });
  source.addEventListener("telemetry", (event) => receive(layer, event, false));
  source.onerror = () => {
    stream.state = "reconnecting";
    renderConnection();
  };
}

const ALLOWED_WINDOWS = ["1h", "4h", "24h"];
const WINDOW_PARAM = ALLOWED_WINDOWS.includes(new URLSearchParams(location.search).get("window")) ? new URLSearchParams(location.search).get("window") : "1h";

async function get(path) {
  const url = new URL(path, api);
  if (path.startsWith("arena/summary")) url.searchParams.set("window", WINDOW_PARAM);
  const response = await fetch(url, {
    cache: "no-store",
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

let summaryInFlight;
let summaryTimer = 0;
let lastSummary = 0;
function refreshSummary() {
  clearTimeout(summaryTimer);
  summaryTimer = 0;
  if (summaryInFlight) return summaryInFlight;
  lastSummary = Date.now();
  summaryInFlight = get("arena/summary").then((data) => {
    for (const key of ["requests", "waf_block", "ids", "edr"]) {
      byId(key).textContent = Number.isFinite(data[key]) ? numbers.format(data[key]) : "—";
    }
    byId("summaryStatus").textContent = "";
  }).catch(() => {
    const available = byId("requests").textContent !== "—";
    byId("summaryStatus").textContent = available
      ? "Counts shown from the last successful refresh."
      : "Telemetry counts are temporarily unavailable.";
  }).finally(() => { summaryInFlight = undefined; });
  return summaryInFlight;
}

function scheduleSummary() {
  if (document.hidden || summaryTimer) return;
  summaryTimer = setTimeout(refreshSummary, Math.max(500, 4000 - (Date.now() - lastSummary)));
}

const sensorRows = [...document.querySelectorAll("[data-sensor]")];
let visibilityInFlight;
function refreshVisibility() {
  if (visibilityInFlight) return visibilityInFlight;
  function update(layers) {
    for (const row of sensorRows) {
      const sensor = layers?.[row.dataset.sensor];
      row.dataset.state = sensor?.state || "unknown";
      row.querySelector(".state").textContent = sensor?.label || "UNAVAILABLE";
    }
  }
  visibilityInFlight = get("arena/visibility").then(
    (data) => update(data.layers),
    () => update(),
  ).finally(() => { visibilityInFlight = undefined; });
  return visibilityInFlight;
}

document.addEventListener("visibilitychange", () => {
  if (!document.hidden) {
    scheduleSummary();
    refreshVisibility();
  }
});
window.addEventListener("pagehide", () => {
  for (const stream of streams.values()) stream.source.close();
});
window.addEventListener("pageshow", ({ persisted }) => {
  if (!persisted) return;
  for (const layer of layers) connect(layer);
  renderConnection();
  refreshSummary();
  refreshVisibility();
});

for (const layer of layers) connect(layer);
refreshSummary();
refreshVisibility();
setInterval(() => {
  if (document.hidden) return;
  refreshSummary();
  refreshVisibility();
}, 30000);

// Time-window selector
(function () {
  const bar = byId("windowSelect");
  if (!bar) return;
  const buttons = [...bar.querySelectorAll("button[data-window]")];
  const mark = () => buttons.forEach((b) => {
    const active = b.dataset.window === WINDOW_PARAM;
    b.style.background = active ? "currentColor" : "transparent";
    b.style.color = active ? "var(--page-bg,#111)" : "inherit";
    b.setAttribute("aria-pressed", String(active));
  });
  mark();
  buttons.forEach((b) => b.addEventListener("click", () => {
    if (b.dataset.window === WINDOW_PARAM) return;
    const url = new URL(location.href);
    url.searchParams.set("window", b.dataset.window);
    location.replace(url.href);
  }));
})();
