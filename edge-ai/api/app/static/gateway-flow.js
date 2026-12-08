"use strict";

const layers = {
  http: { title: "HTTP-WAF", source: "Traefik access log + CrowdSec AppSec", chart: "Requests by gateway peer", target: "Requested systems", targetNote: "HTTP Host + Traefik router", unit: "requests" },
  ids: { title: "Network-IDS", source: "Suricata EVE · retained alerts", chart: "Suricata alerts over time", target: "Observed endpoints", targetNote: "Destination IP + protocol + port", unit: "alerts" },
  edr: { title: "Host-EDR", source: "Wazuh Manager · retained alerts", chart: "Wazuh alerts over time", target: "Observed hosts", targetNote: "Host + Wazuh agent ID", unit: "alerts" },
};
const outcomes = {
  forwarded: ["Forwarded", "green"],
  response: ["Other HTTP responses", "neutral"],
  upstream_error: ["Upstream errors", "neutral"],
  unverified: ["HTTP 403 · unverified", "amber"],
  waf_alert: ["AppSec alert", "amber"],
  waf_block: ["WAF blocked", "red"],
  ids: ["Observed network alerts", "violet"],
  edr: ["Observed host alerts", "cyan"],
};
const trackNotes = {
  forwarded: "Upstream evidence",
  response: "Unverified upstream",
  upstream_error: "Proxying error",
  unverified: "Cause unverified",
  waf_alert: "CrowdSec AppSec alert",
  waf_block: "CrowdSec AppSec evidence",
  ids: "Suricata observations",
  edr: "Wazuh observations",
};
const params = new URLSearchParams(location.search);
const initialLayers = (params.get("layers") || "http").split(",").filter((key) => Object.hasOwn(layers, key));
const state = {
  enabled: new Set(params.get("layers") === "" ? [] : initialLayers.length ? initialLayers : ["http"]),
  window: ["24h", "4h", "1h"].includes(params.get("window")) ? params.get("window") : "24h",
  top: ["20", "40", "80"].includes(params.get("top")) ? params.get("top") : "80",
  query: (params.get("q") || "").slice(0, 120),
  boards: new Map(),
};
const boards = document.getElementById("boards");
const template = document.getElementById("board-template");
const query = document.getElementById("query");
const status = document.getElementById("flow-status");
const api = new URL("api/v1/", location.href);
const utc = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
const clock = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
const count = new Intl.NumberFormat("en");

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}

function svg(tag, attributes) {
  const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
  return element;
}

function button(text, className, handler) {
  const element = node("button", text, className);
  element.type = "button";
  element.addEventListener("click", handler);
  return element;
}

function labelFor(row) {
  return outcomes[row.outcome]?.[0] || layers[row.outcome]?.title || "Retained record";
}

function recordKey(row) { return row && `${row.collection}:${row.id}`; }
function color(key) { return `var(--${outcomes[key][1]})`; }
function setStatus(text, mode) {
  status.dataset.state = mode;
  status.lastElementChild.textContent = text;
}

function syncControls() {
  document.querySelectorAll("[data-layer]").forEach((element) => {
    if (element instanceof HTMLButtonElement) {
      element.setAttribute("aria-pressed", state.enabled.has(element.dataset.layer));
    }
  });
  for (const key of ["window", "top"]) {
    document.querySelectorAll(`button[data-${key}]`).forEach((element) => {
      element.setAttribute("aria-pressed", element.dataset[key] === state[key]);
    });
  }
  document.getElementById("scope").textContent = `${state.window} window · UTC · ${state.enabled.size} selected ${state.enabled.size === 1 ? "layer" : "layers"}`;
}

function syncAddress() {
  const url = new URL(location.href);
  url.searchParams.set("layers", [...state.enabled].join(","));
  url.searchParams.set("window", state.window);
  url.searchParams.set("top", state.top);
  if (state.query) url.searchParams.set("q", state.query);
  else url.searchParams.delete("q");
  history.replaceState(null, "", url);
}

function addBoard(key) {
  const root = template.content.firstElementChild.cloneNode(true);
  const title = root.querySelector("h2");
  const config = layers[key];
  root.dataset.layer = key;
  title.textContent = config.title;
  title.id = `heading-${key}`;
  root.setAttribute("aria-labelledby", title.id);
  root.querySelector(".source-label").textContent = config.source;
  root.querySelector(".target-area h3").textContent = config.target;
  root.querySelector(".target-area p").textContent = config.targetNote;
  root.querySelector(".outcome-area h3").textContent = key === "http" ? "Gateway outcomes" : "Sensor observations";
  const mode = root.querySelector(".chart-mode");
  const board = { root, key, config, mode: "counts", shown: 18, row: null, filter: null, selectedSource: null };
  board.observer = new ResizeObserver(() => scheduleConnections(board));
  board.observer.observe(root.querySelector(".board-grid"));
  mode.addEventListener("click", () => {
    board.mode = board.mode === "counts" ? "change" : "counts";
    renderChart(board);
  });
  root.querySelector(".more-targets").addEventListener("click", () => {
    board.shown += 18;
    renderTargets(board);
  });
  state.boards.set(key, board);
  boards.append(root);
  return board;
}

let generation = 0;
let currentLoad;
async function load() {
  currentLoad?.abort();
  const loadId = ++generation;
  const abort = new AbortController();
  currentLoad = abort;
  syncControls();
  syncAddress();
  for (const [key, board] of state.boards) {
    if (!state.enabled.has(key)) {
      board.observer.disconnect();
      cancelAnimationFrame(board.drawing);
      board.root.remove();
      state.boards.delete(key);
    }
  }
  boards.querySelector(".empty-panel")?.remove();
  if (!state.enabled.size) {
    currentLoad = null;
    setStatus("No detection layer selected", "idle");
    boards.append(node("p", "Choose HTTP-WAF, Network-IDS or Host-EDR above.", "empty-panel"));
    return;
  }
  setStatus("Loading retained telemetry…", "loading");
  const controls = new URLSearchParams({ window: state.window, top: state.top, q: state.query });
  const selected = Object.keys(layers).filter((key) => state.enabled.has(key));
  const results = await Promise.allSettled(selected.map(async (key) => {
    const board = state.boards.get(key) || addBoard(key);
    board.root.setAttribute("aria-busy", "true");
    try {
      const response = await fetch(new URL(`gateway-flow/${key}?${controls}`, api), {
        signal: AbortSignal.any([abort.signal, AbortSignal.timeout(15000)]),
        cache: "no-store",
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      if (loadId !== generation) return;
      const id = recordKey(board.row);
      board.data = data;
      board.filter = null;
      board.selectedSource = null;
      board.shown = 18;
      board.candidates = null;
      board.candidateError = false;
      board.candidateLoading = false;
      board.row = [...data.recent, ...data.alert_records, ...data.targets.flatMap((target) => target.records)]
        .find((row) => recordKey(row) === id) || data.recent[0] || null;
      renderBoard(board);
      return data;
    } catch (error) {
      if (loadId !== generation) return;
      board.data = null;
      board.root.querySelector(".board-grid").hidden = true;
      board.root.querySelector(".evidence").replaceChildren(
        node("p", `Could not load ${board.config.title}. Use Refresh to retry. (${error.message})`, "empty-panel"),
      );
      throw error;
    } finally {
      if (loadId === generation) board.root.removeAttribute("aria-busy");
    }
  }));
  if (loadId !== generation) return;
  currentLoad = null;
  for (const key of selected) boards.append(state.boards.get(key).root);
  const loaded = results.filter((result) => result.status === "fulfilled").map((result) => result.value);
  if (loaded.length < selected.length) {
    setStatus(`${loaded.length} of ${selected.length} layers loaded · use Refresh to retry`, "error");
    return;
  }
  const end = loaded[0].end;
  const sample = loaded.some((data) => data.sampled) ? " · bounded sample" : "";
  setStatus(`Retained telemetry · as of ${utc.format(new Date(end))} UTC${sample}`, "ready");
}

function renderBoard(board) {
  const { root, data, key } = board;
  root.querySelector(".board-grid").hidden = false;
  const totals = root.querySelector(".layer-totals");
  const entries = key === "http" ? Object.keys(outcomes).filter((item) => item !== "ids" && item !== "edr") : [key];
  totals.replaceChildren(...entries.filter((item) => data.outcomes[item] || item === key).map((item) => {
    const part = node("span", outcomes[item][0] + " ");
    part.append(node("strong", count.format(data.outcomes[item] || 0)));
    return part;
  }));
  renderSources(board);
  renderChart(board);
  renderTargets(board);
  renderProfiles(board);
  renderInspector(board);
  renderEvidence(board);
}

function renderSources(board) {
  const { data, key, config, root } = board;
  const aside = root.querySelector(".sources");
  aside.replaceChildren();
  const unit = key === "http" ? "records" : config.unit;
  const groups = [];
  if (key === "http") groups.push(["Country · recorded", data.countries, null]);
  groups.push([{ http: "Network zone · peer", ids: "Capture interface", edr: "Endpoint agents" }[key], data.groups, null]);
  groups.push([key === "edr" ? "Top hosts" : "Top source IPs", data.series.slice(0, 8).map((series) => [series.source, series.count]), "source"]);
  for (const [title, entries, kind] of groups) {
    if (!entries.length) continue;
    const section = node("section", undefined, "source-section");
    section.append(node("h3", title));
    const max = Math.max(...entries.map((entry) => entry[1]));
    for (const [name, total] of entries) {
      const card = kind
        ? button(undefined, "source-row", () => chooseSource(board, name))
        : node("div", undefined, "source-row");
      card.title = name;
      if (kind) card.setAttribute("aria-pressed", board.selectedSource === name);
      const meter = node("div", undefined, "meter");
      meter.setAttribute("aria-hidden", "true");
      const bar = node("b");
      bar.style.width = `${total / max * 100}%`;
      meter.append(bar);
      card.append(node("strong", name), node("span", `${count.format(total)} ${kind ? config.unit : unit}`), meter);
      section.append(card);
    }
    aside.append(section);
  }
}

function chooseSource(board, name) {
  const series = board.data.series.find((item) => item.source === name);
  if (!series) return;
  board.selectedSource = name;
  board.filter = null;
  selectRecord(board, series.latest);
  board.root.querySelectorAll("button.source-row").forEach((item) => item.setAttribute("aria-pressed", item.title === name));
  renderChart(board);
}

function makePlot(board, values, change) {
  const x = (index) => 53 + index * (540 / Math.max(1, board.data.bins - 1));
  const actualMin = Math.min(0, ...values.flatMap(({ points }) => points));
  const actualMax = Math.max(change ? 10 : 1, ...values.flatMap(({ points }) => points));
  const logScale = !change && actualMax >= 50;
  const stepRaw = (actualMax - actualMin) / 5;
  const magnitude = 10 ** Math.floor(Math.log10(stepRaw));
  const step = Math.max(1, ([1, 2, 5, 10].find((value) => value >= stepRaw / magnitude) || 10) * magnitude);
  const bot = Math.floor(actualMin / step) * step;
  const power = 10 ** Math.floor(Math.log10(actualMax));
  const top = logScale ? (actualMax > power * 5 ? power * 10 : actualMax > power * 2 ? power * 5 : power * 2) : Math.ceil(actualMax / step) * step;
  const y = (value) => 348 - (logScale
    ? Math.log1p(value) / Math.log1p(top)
    : (value - bot) / (top - bot)) * 331;
  board.chartEnds = new Map(values.map((entry) => [entry.source, y(entry.points.at(-1)) / 385]));
  const plot = svg("svg", { viewBox: "0 0 608 385", preserveAspectRatio: "none", role: "img", "aria-label": board.config.chart });
  plot.append(svg("rect", { x: 53, y: 17, width: 540, height: 331, class: "plot-fill" }));
  const ticks = logScale ? [0, 1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000].filter((tick) => tick <= top)
    : Array.from({ length: Math.round((top - bot) / step) + 1 }, (_, index) => bot + index * step);
  for (const tick of ticks) {
    const yTick = y(tick);
    plot.append(svg("line", { x1: 53, y1: yTick, x2: 593, y2: yTick, class: tick === 0 ? "chart-grid chart-base" : "chart-grid" }));
    const label = svg("text", { x: 48, y: yTick + 4, "text-anchor": "end", class: "chart-axis" });
    label.textContent = change ? `${new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 }).format(tick)}%` : count.format(tick);
    plot.append(label);
  }
  const start = new Date(board.data.start).getTime();
  for (let tick = 0; tick <= 4; tick++) {
    const index = Math.round(tick * (board.data.bins - 1) / 4);
    const px = x(index);
    const date = new Date(start + index * board.data.interval * 60000);
    plot.append(svg("line", { x1: px, y1: 17, x2: px, y2: 348, class: "chart-grid" }));
    const label = svg("text", { x: px, y: 372, "text-anchor": tick === 4 ? "end" : "middle", class: "chart-axis" });
    label.textContent = clock.format(date);
    plot.append(label);
  }
  const ordered = values.slice().reverse();
  ordered.sort((a, b) => Number(a.source === board.selectedSource) - Number(b.source === board.selectedSource));
  const highlighted = board.selectedSource
    ? ordered.filter((series) => series.source === board.selectedSource)
    : ordered.filter((series) => series.rank < 4).sort((a, b) => Math.max(...b.points) - Math.max(...a.points));
  const labels = highlighted.map((series) => ({
    series,
    y: y(Math.max(...series.points)) - 5,
  }));
  const labelPositions = new Map();
  let lastLabel = 10;
  for (const entry of labels) {
    const labelY = Math.max(lastLabel + 15, Math.min(334, entry.y));
    if (labelY > 343) break;
    labelPositions.set(entry.series.source, labelY);
    lastLabel = labelY;
  }
  for (const series of ordered) {
    const path = series.points.map((value, index) => `${index ? "L" : "M"}${x(index).toFixed(1)} ${y(value).toFixed(1)}`).join(" ");
    const trace = svg("path", { d: path, class: `chart-trace ${series.rank < 6 ? "prominent" : ""} ${series.source === board.selectedSource ? "selected" : ""}` });
    const target = svg("path", { d: path, class: "chart-hit" });
    const title = svg("title", {});
    title.textContent = `${series.source} · ${count.format(series.count)} ${board.config.unit}`;
    target.append(title);
    target.addEventListener("click", () => chooseSource(board, series.source));
    plot.append(trace, target);
    if (labelPositions.has(series.source)) {
      const text = svg("text", { x: 586, y: labelPositions.get(series.source), "text-anchor": "end", class: "trace-label" });
      const name = series.source.length > 24 ? series.source.slice(0, 21) + "…" : series.source;
      text.textContent = `${name} · ${count.format(series.count)}`;
      plot.append(text);
    }
  }
  board.logScale = logScale;
  return plot;
}

function renderChart(board) {
  const { data, root, key } = board;
  const spread = root.querySelector(".spread-plot");
  const wrap = root.querySelector(".chart-wrap");
  const hasBaseline = key === "http" && data.series.some((item) => item.prior_mean > 0);
  const change = hasBaseline && board.mode === "change";
  const toggle = root.querySelector(".chart-mode");
  toggle.hidden = !hasBaseline;
  toggle.textContent = change ? "Show counts" : "Show change";
  root.querySelector(".chart-head h3").textContent = change ? "Requests vs. prior window" : board.config.chart;
  root.querySelector(".chart-head p").textContent = change
    ? `${data.interval} min · % vs. prior retained mean · missing baselines omitted`
    : `${data.interval} min bins · UTC${key === "http" ? " · recorded peer" : ""}`;
  if (!data.series.length) {
    board.chartEnds = new Map();
    spread.replaceChildren();
    wrap.replaceChildren(node("p", "No retained records in this view.", "empty-panel"));
    scheduleConnections(board);
    return;
  }
  const dots = svg("svg", { viewBox: "0 0 608 32", preserveAspectRatio: "none" });
  dots.append(svg("line", { x1: 53, x2: 593, y1: 15, y2: 15, class: "chart-grid chart-base" }));
  const max = data.series[0].count;
  const min = Math.min(...data.series.map((entry) => entry.count));
  const span = Math.max(1, Math.log1p(max) - Math.log1p(min));
  data.series.forEach((item, index) => {
    const spreadX = (Math.log1p(item.count) - Math.log1p(min)) / span;
    const dot = svg("circle", { cx: 65 + spreadX * 513 + index % 7 * 1.5, cy: 6 + index % 6 * 4, r: 3, fill: "var(--accent)", opacity: index < 5 ? 1 : .55 });
    dots.append(dot);
  });
  spread.replaceChildren(dots);
  const values = data.series.map((item, rank) => ({
    ...item, rank,
    points: change ? (item.prior_mean > 0 ? item.counts.map((value) => 100 * (value / item.prior_mean - 1)) : []) : item.counts,
  })).filter((item) => item.points.length);
  wrap.replaceChildren(makePlot(board, values, change));
  if (board.logScale) root.querySelector(".chart-head p").textContent += " · logarithmic counts";
  scheduleConnections(board);
}

function renderChannels(board) {
  const { key, root, data } = board;
  const channels = root.querySelector(".flow-channels");
  const list = node("div", undefined, "outcome-list");
  const active = key === "http"
    ? ["forwarded", "response", "upstream_error", "unverified", "waf_alert", "waf_block"].filter((item) => data.outcomes[item])
    : data.total ? [key] : [];
  const position = { forwarded: .22, response: .46, upstream_error: .55, unverified: .66, waf_alert: .76, waf_block: .86, ids: .47, edr: .47 };
  for (const outcome of active) {
    const matching = data.outcome_records[outcome] || [];
    const chip = button(outcomes[outcome][0], "outcome-chip", () => {
      board.filter = { title: outcomes[outcome][0], records: matching };
      if (matching.length) selectRecord(board, matching[0]);
      else renderInspector(board);
    });
    chip.dataset.outcome = outcome;
    chip.style.top = `${position[outcome] * 100}%`;
    chip.style.setProperty("--tone", color(outcome));
    chip.append(node("b", count.format(data.outcomes[outcome])), node("span", trackNotes[outcome]));
    list.append(chip);
  }
  if (!active.length) list.append(node("p", "No retained events", "empty"));
  channels.replaceChildren(list);
  scheduleConnections(board);
}

function scheduleConnections(board) {
  cancelAnimationFrame(board.drawing);
  board.drawing = requestAnimationFrame(() => drawConnections(board));
}

function drawConnections(board) {
  const { root, data, chartEnds } = board;
  const mount = root.querySelector(".flow-connections");
  const grid = root.querySelector(".board-grid").getBoundingClientRect();
  const diagram = root.querySelector(".chart-wrap svg");
  if (!data || !diagram || !grid.width || getComputedStyle(mount).display === "none") {
    mount.replaceChildren();
    return;
  }
  const rect = diagram.getBoundingClientRect();
  const x0 = rect.left + rect.width * 593 / 608 - grid.left;
  const outcomeRect = root.querySelector(".outcome-area").getBoundingClientRect();
  const x1 = outcomeRect.left - grid.left;
  const band = outcomeRect.width;
  const pinch = x1 + band * .31;
  const release = x1 + band * .72;
  const ending = x1 + band * .98;
  const paths = svg("svg", { viewBox: `0 0 ${grid.width} ${grid.height}` });
  const tiles = [...root.querySelectorAll(".target")];
  const columns = new Set(tiles.map((tile) => tile.offsetLeft)).size || 1;
  const laneEnd = new Map();
  tiles.forEach((tile, index) => {
    const rowTile = tiles[index - index % columns];
    const endpoint = rowTile.getBoundingClientRect();
    laneEnd.set(index, [endpoint.left - grid.left - 4, endpoint.top - grid.top + endpoint.height * (.27 + .22 * (index % columns))]);
  });
  const selected = board.selectedSource;
  const chips = root.querySelectorAll(".outcome-chip[data-outcome]");
  for (const chip of chips) {
    const outcome = chip.dataset.outcome;
    const chipRect = chip.getBoundingClientRect();
    const center = chipRect.bottom - grid.top + 14;
    const standAlone = outcome.startsWith("waf");
    const reaches = outcome === "forwarded" || outcome === "ids" || outcome === "edr";
    const joins = data.targets.slice(0, tiles.length).flatMap((target, index) => target.contributors
      .filter(([[source, type]]) => type === outcome && chartEnds.has(source))
      .slice(0, 5)
      .map(([[source], weight]) => ({ source, index, weight })));
    const lines = standAlone
      ? (data.outcome_records[outcome] || []).map((row) => ({ source: row.source, weight: 1 }))
      : joins.slice(0, 90);
    if (!lines.length) continue;
    const thickness = outcome === "forwarded" || board.key !== "http" ? Math.min(96, lines.length * 2.1) : Math.min(20, lines.length * 1.4);
    const offset = (index) => thickness * ((index + .5) / lines.length - .5);
    if (lines.length > 4) {
      paths.append(svg("rect", {
        x: pinch - 3, y: center - thickness / 2 - 3,
        width: release - pinch + 5, height: thickness + 6, rx: 8,
        fill: color(outcome), "fill-opacity": .045, stroke: color(outcome),
        "stroke-opacity": .25, class: "flow-band",
      }));
    }
    lines.forEach((line, index) => {
      const curveY = center + offset(index);
      const observedY = rect.top - grid.top + (chartEnds.get(line.source) ?? .86) * rect.height;
      const inletY = standAlone ? curveY + (outcome === "waf_block" ? 14 : -14) : observedY;
      const [endX, endY] = reaches ? laneEnd.get(line.index) : [ending - (standAlone ? 0 : 14), curveY];
      const from = standAlone ? x1 + band * .12 : x0;
      const opacity = selected && selected !== line.source ? .13 : Math.min(.82, .29 + Math.log1p(line.weight) * .13);
      const outBend = release + (endX - release) * .55;
      paths.append(svg("path", {
        d: `M${from} ${inletY} C${from + (pinch - from) * .57} ${inletY},${pinch - 15} ${curveY},${pinch} ${curveY} H${release} C${outBend} ${curveY},${outBend} ${endY},${endX} ${endY}`,
        class: "flow-thread", stroke: color(outcome), opacity,
        "stroke-width": line.source === selected ? 1.8 : Math.min(1.65, .7 + Math.log1p(line.weight) * .18),
        ...(standAlone || board.key !== "http" ? { "stroke-dasharray": "3 3" } : {}),
      }));
      if (index < 36 || reaches) paths.append(svg("circle", { cx: endX, cy: endY, r: 1.45, fill: color(outcome), opacity }));
    });
  }
  const record = board.row;
  if (record?.outcome === "waf_block" && record.target !== "Host unrecorded") {
    const detail = root.querySelector(".record-card")?.getBoundingClientRect();
    const chip = root.querySelector('[data-outcome="waf_block"]')?.getBoundingClientRect();
    if (detail && chip && detail.left - grid.left > ending + 20) {
      const x = detail.left - grid.left - 5;
      const fromY = chip.bottom - grid.top + 14;
      const y = Math.max(detail.top - grid.top + 12, Math.min(fromY, detail.bottom - grid.top - 12));
      paths.append(svg("path", {
        d: `M${ending} ${fromY} C${ending + 20} ${fromY},${ending + 24} ${y},${ending + 44} ${y} H${x}`,
        class: "flow-thread", stroke: color("waf_block"), "stroke-width": 1.15, "stroke-dasharray": "2 4",
      }));
      const label = svg("text", { x: ending + 51, y: y - 7, class: "chart-axis" });
      label.textContent = "Requested target only";
      paths.append(label);
    }
  }
  mount.replaceChildren(paths);
}

function markTargets(board) {
  board.root.querySelectorAll(".target").forEach((element, index) => {
    const target = board.data.targets[index];
    const belongs = target.records.some((row) => recordKey(row) === recordKey(board.row));
    element.setAttribute("aria-pressed", belongs);
  });
}

function targetName(board, target) {
  return board.key === "http" && target.detail ? target.detail.split("@")[0] : target.name;
}

function chooseTarget(board, target) {
  board.filter = { title: targetName(board, target), records: target.records };
  board.selectedSource = null;
  selectRecord(board, target.records[0]);
  renderSources(board);
  renderChart(board);
}

function renderTargets(board) {
  const list = board.root.querySelector(".targets");
  const { targets } = board.data;
  list.replaceChildren();
  const max = targets[0]?.count || 1;
  for (const target of targets.slice(0, board.shown)) {
    const tile = button(undefined, "target", () => chooseTarget(board, target));
    const unit = board.config.unit;
    tile.title = [target.name, target.detail, `${target.count} ${unit}`].filter(Boolean).join(" · ");
    const meter = node("span", undefined, "meter");
    meter.setAttribute("aria-hidden", "true");
    const bar = node("b");
    bar.style.width = `${target.count / max * 100}%`;
    meter.append(bar);
    const name = targetName(board, target);
    tile.append(node("strong", name), node("span", `${count.format(target.count)} ${unit}`));
    const meta = board.key === "http" ? (target.detail ? target.name : "") : target.detail;
    if (meta) tile.append(node("span", meta, "target-meta"));
    tile.append(meter);
    list.append(tile);
  }
  if (!targets.length) list.append(node("p", "No recorded destinations", "empty"));
  const more = board.root.querySelector(".more-targets");
  more.hidden = board.shown >= targets.length;
  more.textContent = `Show more (${targets.length - board.shown})`;
  markTargets(board);
  renderChannels(board);
}

function renderProfiles(board) {
  const wrap = board.root.querySelector(".flow-profiles");
  const profiles = board.data.targets.slice(0, 2).map((target) => {
    const card = button(undefined, "flow-profile", () => chooseTarget(board, target));
    card.title = [target.name, target.detail].filter(Boolean).join(" · ");
    card.append(node("strong", targetName(board, target)),
      node("span", `${count.format(target.count)} ${board.config.unit}`));
    const bins = target.contributors.slice(0, 8);
    if (bins.length) {
      const bars = node("div", undefined, "profile-bars");
      bars.setAttribute("aria-label", "Volume of top contributing sources");
      const max = Math.max(...bins.map(([, value]) => value), 1);
      bins.forEach(([[source, outcome], value]) => {
        const bar = node("i");
        bar.title = `${source} · ${count.format(value)}`;
        bar.style.width = `${Math.max(3, 100 * value / max)}%`;
        bar.style.background = color(outcome);
        bars.append(bar);
      });
      card.append(bars);
    }
    return card;
  });
  wrap.replaceChildren(...profiles);
}

function metrics(entries) {
  const list = node("dl", undefined, "metrics");
  for (const [name, value] of entries) {
    if (value === "" || value === undefined || value === null) continue;
    const pair = node("div");
    pair.append(node("dt", name), node("dd", String(value)));
    list.append(pair);
  }
  return list;
}

function recordFields(row, layer) {
  const when = `${utc.format(new Date(row.time))} UTC`;
  const common = [["Time", when], ["Time basis", row.time_basis]];
  if (row.collection === "requests") {
    return [...common, ["Gateway peer", row.source], ["Zone", row.zone], ["Country", row.country],
      ["Device", row.device], ["Provider", row.provider], ["HTTP Host", row.target], ["Traefik router", row.target_detail],
      ["HTTP status", row.status || "Unrecorded"], ["Origin status", row.origin_status ?? "Unrecorded"], ["Origin evidence", row.origin_evidence],
      ["Duration", `${row.duration_ms} ms`]];
  }
  const evidence = [...common, ["Alert ID", row.alert_id], ["Severity", row.severity]];
  if (layer === "http") {
    return [...evidence, ["CrowdSec source", row.source], ["Requested target", row.target],
      ["Method", row.method], ["Path", row.path], ["Rule", row.rule], ["Country", row.country],
      ["Network zone", row.zone], ["Provider / AS", row.provider]];
  }
  if (layer === "ids") {
    return [...evidence, ["Source IP", row.source], ["Source port", row.source_port],
      ["Destination IP", row.target], ["Destination port", row.destination_port],
      ["Protocol", row.protocol], ["Interface", row.interface], ["Signature ID", row.rule], ["Suricata level", row.sensor_level]];
  }
  return [...evidence, ["Host", row.target], ["Agent ID", row.agent_id], ["Agent IP", row.target_ip],
    ["Remote IP · recorded", row.remote_ip], ["Rule ID", row.rule], ["Wazuh level", row.sensor_level]];
}

function selectRecord(board, row) {
  board.row = row;
  board.candidates = null;
  board.candidateError = false;
  board.candidateLoading = false;
  renderInspector(board);
  renderEvidence(board);
  markTargets(board);
  scheduleConnections(board);
}

function recordList(board, rows) {
  const wrap = node("div", undefined, "record-list");
  for (const row of rows) {
    const item = button(undefined, "record-row", () => {
      selectRecord(board, row);
      board.root.querySelector(".inspector details")?.setAttribute("open", "");
      const current = [...board.root.querySelectorAll(".record-row")].find((entry) => entry.getAttribute("aria-pressed") === "true");
      current?.focus({ preventScroll: true });
    });
    item.setAttribute("aria-pressed", recordKey(row) === recordKey(board.row));
    item.append(node("strong", labelFor(row)), node("span", `${clock.format(new Date(row.time))} · ${row.source} → ${row.target}`));
    wrap.append(item);
  }
  return wrap;
}

function destinationHighlights(board) {
  return board.data.targets.slice(0, 2).map((target) => {
    const card = button(undefined, "highlight-card", () => chooseTarget(board, target));
    const title = targetName(board, target);
    const unit = board.config.unit;
    const tally = node("span", `${count.format(target.count)} ${unit}`);
    const chart = svg("svg", { viewBox: "0 0 100 30", preserveAspectRatio: "none", "aria-hidden": "true" });
    const counts = target.contributors.slice(0, 9).map(([, value]) => value);
    const max = Math.max(...counts, 1);
    const width = 100 / Math.max(1, counts.length);
    counts.forEach((value, index) => {
      const barHeight = 27 * value / max;
      chart.append(svg("rect", { x: 1 + index * width, y: 30 - barHeight,
        width: Math.max(1, width - 3), height: barHeight, rx: 1, fill: "var(--accent)", opacity: .73 }));
    });
    card.title = `${target.name} · ${title}`;
    card.append(node("strong", title), tally, chart);
    return card;
  });
}

function renderInspector(board) {
  const region = board.root.querySelector(".inspector-content");
  const { row, filter, data, key } = board;
  const recent = filter ? filter.records : data.recent;
  const cards = node("div", undefined, "destination-highlights");
  cards.append(...destinationHighlights(board));
  const record = node("div", undefined, "record-card");
  const parts = [];
  if (row) {
    parts.push(node("h4", row.title || row.target));
    const fields = recordFields(row, key);
    const priority = {
      requests: ["Time", "Gateway peer", "HTTP status", "Traefik router"],
      ids: ["Time", "Source IP", "Destination IP", "Signature ID"],
      edr: ["Time", "Host", "Agent ID", "Rule ID"],
      http: ["Time", "CrowdSec source", "Requested target", "Rule"],
    }[row.collection === "requests" ? "requests" : key];
    parts.push(node("p", labelFor(row), "inspection-note"), metrics(fields.filter(([name]) => priority.includes(name))));
    const more = node("details");
    more.append(node("summary", "Full record details"), metrics(fields.filter(([name]) => !priority.includes(name))));
    parts.push(more);
    if (row.collection === "requests" && row.origin_status == null && !row.origin_evidence) {
      parts.push(node("p", "This access record lacks OriginStatus. Upstream delivery is unverified.", "inspection-note"));
    }
    if (key === "http" && row.collection === "incidents") {
      parts.push(node("p", "AppSec alert evidence. Request-level correlation is unverified.", "inspection-note"));
    }
    if (row.user_agent) {
      const agent = node("details");
      agent.append(node("summary", "Recorded User-Agent"), node("p", row.user_agent, "inspection-note wrap-anywhere"));
      parts.push(agent);
    }
  } else {
    parts.push(node("p", "Select a line, source or destination to inspect a retained record.", "empty"));
  }
  const list = node("details");
  list.open = !!filter || !row;
  list.append(node("summary", filter ? `Recent records · ${filter.title}` : "Recent records"));
  list.append(recent.length ? recordList(board, recent) : node("p", "No recent records for this selection.", "empty"));
  parts.push(list);
  if (key === "http" && data.alert_records.length && !filter) {
    const alerts = node("details");
    alerts.append(node("summary", "Retained CrowdSec AppSec alerts"), recordList(board, data.alert_records));
    parts.push(alerts);
  }
  record.append(...parts);
  region.replaceChildren(cards, record);
}

async function loadCandidates(board) {
  const row = board.row;
  if (!row || board.candidateLoading) return;
  board.candidateLoading = true;
  board.candidateError = false;
  renderEvidence(board);
  try {
    const response = await fetch(new URL(`investigation/timeline/${row.collection}/${row.id}?minutes=15`, api), {
      cache: "no-store", signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) throw new Error("Timeline unavailable");
    const timeline = await response.json();
    if (board.row !== row) return;
    board.candidates = timeline.items.filter((item) => (item.source === "suricata" || item.source === "wazuh")
      && item.match_reasons.length > 0 && (row.collection !== "incidents" || item.id !== row.id));
  } catch {
    if (board.row === row) board.candidateError = true;
  } finally {
    if (board.row === row) {
      board.candidateLoading = false;
      renderEvidence(board);
    }
  }
}

async function inspectCandidate(board, item) {
  const anchor = board.row;
  try {
    const response = await fetch(new URL(`gateway-flow/details/incidents/${item.id}`, api), { signal: AbortSignal.timeout(15000) });
    if (!response.ok) throw new Error("Alert unavailable");
    const row = await response.json();
    if (board.row !== anchor) return;
    const region = board.root.querySelector(".inspector-content");
    const kind = item.source === "suricata" ? "ids" : "edr";
    const title = node("h4", row.title || row.target);
    title.tabIndex = -1;
    region.replaceChildren(title, node("p", `${layers[kind].title} · ${item.match_reasons.join(" · ")}`, "inspection-note"),
      metrics(recordFields(row, kind)), button("Back to selected record", "small-action", () => renderInspector(board)));
    title.focus();
  } catch {
    if (board.row === anchor) {
      board.root.querySelector(".inspector-content").append(node("p", "Could not load the candidate alert.", "inspection-note"));
    }
  }
}

function renderEvidence(board) {
  const section = board.root.querySelector(".evidence");
  const label = node("strong", "Candidate evidence");
  const lane = node("div", undefined, "evidence-lane");
  const dash = node("i", undefined, "dashed");
  dash.setAttribute("aria-hidden", "true");
  const text = board.key === "http" ? "Network-IDS / Host-EDR · candidate associations" :
    board.key === "ids" ? "Suricata · IP or mapped endpoint + time" : "Wazuh · agent or mapped host + time";
  const trigger = button(board.candidateLoading ? "Checking…" : "Find candidate alerts", "small-action", () => loadCandidates(board));
  trigger.disabled = !board.row || board.candidateLoading;
  lane.append(label, dash, node("span", text), trigger);
  section.replaceChildren(lane);
  if (board.candidateError) section.append(node("p", "Candidate search failed. Retry above.", "inspection-note"));
  if (board.candidates) {
    const results = node("div", undefined, "candidate-list");
    results.append(node("p", "Ingested within ±15 min · shared identity or declared mapping · candidate only", "inspection-note"));
    if (!board.candidates.length) results.append(node("p", "No matching retained Suricata or Wazuh alerts in this search.", "empty"));
    for (const item of board.candidates) {
      results.append(button(`${item.source === "suricata" ? "Suricata" : "Wazuh"} · ${item.endpoint || item.dest_ip || item.alert_id} · ${item.match_reasons.join(" · ")}`, "small-action", () => inspectCandidate(board, item)));
    }
    section.append(results);
  }
}

document.querySelectorAll("button[data-layer]").forEach((toggle) => toggle.addEventListener("click", () => {
  const key = toggle.dataset.layer;
  if (state.enabled.has(key)) state.enabled.delete(key);
  else state.enabled.add(key);
  void load();
}));
for (const key of ["window", "top"]) {
  document.querySelectorAll(`button[data-${key}]`).forEach((toggle) => toggle.addEventListener("click", () => {
    if (state[key] === toggle.dataset[key]) return;
    state[key] = toggle.dataset[key];
    void load();
  }));
}
query.value = state.query;
let inputTimer;
function updateSearch() {
  clearTimeout(inputTimer);
  const next = query.value.trim();
  if (state.query === next) return;
  state.query = next;
  void load();
}
query.addEventListener("input", () => {
  clearTimeout(inputTimer);
  inputTimer = setTimeout(updateSearch, 325);
});
document.getElementById("flow-search").addEventListener("submit", (event) => {
  event.preventDefault();
  updateSearch();
});
document.addEventListener("keydown", (event) => {
  if (event.key !== "/" || event.ctrlKey || event.altKey || event.metaKey || event.target.closest?.("input, textarea, select, [contenteditable]")) return;
  event.preventDefault();
  query.focus();
});
document.getElementById("refresh").addEventListener("click", () => void load());
void load();
