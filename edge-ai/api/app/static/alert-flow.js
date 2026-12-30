"use strict";

const SOURCES = {
  // [name, what it does (shown under the name), colour, badge]
  wazuh: ["Wazuh", "เฝ้าเครื่อง: ไฟล์ ล็อก การตั้งค่า", "#2563eb", "WZ"],
  suricata: ["Suricata", "ตรวจทราฟฟิกเครือข่าย (IDS)", "#ea580c", "SU"],
  crowdsec: ["CrowdSec", "WAF และแบน IP ที่โจมตี", "#7c3aed", "CS"],
  falco: ["Falco", "เฝ้าพฤติกรรม container", "#0d9488", "FA"],
  trivy: ["Trivy", "สแกนช่องโหว่ใน image", "#0891b2", "TR"],
  yara: ["YARA", "สแกนไฟล์หามัลแวร์", "#be123c", "YA"],
  nuclei: ["Nuclei", "สแกนช่องโหว่เว็บของเรา", "#4f46e5", "NU"],
  semgrep: ["Semgrep", "สแกนช่องโหว่ในโค้ด", "#15803d", "SG"],
  kev: ["ค้นย้อนหลัง", "CVE ที่เพิ่งถูกใช้โจมตีจริง", "#a16207", "KV"],
};
const OUTCOMES = {
  contained: ["บล็อกหรือหน่วงแล้ว", "ระบบดำเนินการจริง", "#16a34a"],
  needs_you: ["รอคุณอนุมัติ", "", "#dc2626"],
  declined: ["คนปฏิเสธ", "ตัดสินโดยคน", "#7c3aed"],
  action_failed: ["ดำเนินการไม่สำเร็จ", "อนุมัติแล้วแต่ทำไม่ได้ หรือไม่รู้ผล", "#ea580c"],
  expired: ["หมดอายุ", "ปิดเพราะเลยเวลาที่คำสั่งมีผล", "#64748b"],
  policy_stopped: ["Policy ไม่อนุญาต", "AI เสนอ แต่กฎไม่ยอมให้ทำ", "#d97706"],
  no_action: ["AI ดูแล้ว ไม่ต้องทำอะไร", "ประเมินแล้วไม่เสนอการตอบโต้", "#0ea5e9"],
  proposed_only: ["AI เสนอ แต่ไม่มีคำขอ", "ไม่มีคำขออนุมัติถูกบันทึก", "#a16207"],
  ai_skipped: ["AI วิเคราะห์ไม่จบ", "ติดโควตา หมดเวลา ตอบผิดรูปแบบ หรือหลุดคิว", "#f59e0b"],
  queued: ["รอ AI วิเคราะห์", "", "#2563eb"],
  not_picked: ["ไม่ได้เข้าคิว", "ยังไม่ได้ส่งให้ AI", "#94a3b8"],
};
const WINDOW_TEXT = { "24h": "24 ชั่วโมงล่าสุด", "7d": "7 วันล่าสุด", all: "ทั้งหมดที่เก็บไว้" };
const TOP_SOURCES = 6;
const api = new URL("api/v1/", location.href);
const svgNS = "http://www.w3.org/2000/svg";
const motionButton = document.getElementById("af-motion");
// On by default, even where the system asks for reduced motion; the button
// on the page turns it off and the choice is remembered in this browser.
function motionOn() {
  return localStorage.getItem("af-motion") !== "off";
}
function applyMotion() {
  const on = motionOn();
  document.body.classList.toggle("motion-off", !on);
  motionButton.setAttribute("aria-pressed", String(on));
  motionButton.textContent = `ภาพเคลื่อนไหว: ${on ? "เปิด" : "ปิด"}`;
  motionButton.setAttribute("aria-label", motionButton.textContent);
  motionButton.title = "ค่าเริ่มต้นคือเปิด กดเพื่อสลับ";
}

// Dark by default; the button switches to light, and the choice is remembered
// in this browser. alert-flow-theme.js sets it before first paint.
const themeButton = document.getElementById("af-theme");
function theme() {
  return localStorage.getItem("af-theme") === "light" ? "light" : "dark";
}
function applyTheme() {
  const dark = theme() === "dark";
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  document.querySelector('meta[name="theme-color"]')?.setAttribute("content", dark ? "#0e131b" : "#f6f7f9");
  themeButton.setAttribute("aria-pressed", String(dark));
  themeButton.textContent = `โหมด: ${dark ? "มืด" : "สว่าง"}`;
  themeButton.setAttribute("aria-label", `${themeButton.textContent} กดเพื่อสลับ`);
  themeButton.title = "ค่าเริ่มต้นคือโหมดมืด กดเพื่อสลับ";
}
const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

const stage = document.getElementById("af-stage");
const links = document.getElementById("af-links");
// Live dots fly in their own layer, which draw() puts back after each redraw.
const liveLayer = document.createElementNS(svgNS, "g");
liveLayer.setAttribute("class", "live");
const sourceList = document.getElementById("af-sources");
const outcomeList = document.getElementById("af-outcomes");
const totalEl = document.getElementById("af-total");
const statusEl = document.getElementById("af-status");
const alsoEl = document.getElementById("af-also");
const params = new URLSearchParams(location.search);
const state = {
  window: ["24h", "7d", "all"].includes(params.get("window")) ? params.get("window") : "24h",
  data: null,
  focus: null,
  locked: false,
};

const fmt = (n) => Number(n || 0).toLocaleString("en-US");
function age(iso) {
  if (!iso) return "";
  const minutes = Math.max(0, (Date.now() - new Date(iso).getTime()) / 60000);
  if (minutes < 60) return `${Math.round(minutes)} นาที`;
  if (minutes < 1440) return `${Math.round(minutes / 60)} ชั่วโมง`;
  return `${Math.round(minutes / 1440)} วัน`;
}
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function groupedSources(data) {
  const top = data.sources.slice(0, TOP_SOURCES);
  const rest = data.sources.slice(TOP_SOURCES);
  if (!rest.length) return top;
  const merged = { source: "__more", total: 0, outcomes: {}, members: rest.map((s) => s.source) };
  for (const s of rest) {
    merged.total += s.total;
    for (const [k, v] of Object.entries(s.outcomes)) merged.outcomes[k] = (merged.outcomes[k] || 0) + v;
  }
  return [...top, merged];
}

function sourceMeta(key, item) {
  if (key === "__more") return [`+${item.members.length} แหล่งอื่น`, item.members.join(", "), "#94a3b8", "…"];
  return SOURCES[key] || [key, "แหล่งอื่น", "#94a3b8", key.slice(0, 2).toUpperCase()];
}

function outcomeSub(key, outcome, data) {
  if (key === "needs_you") {
    const also = data.also;
    return `${fmt(also.open_requests)} คำขอเปิดอยู่ทั้งระบบ` + (also.oldest_request ? ` · เก่าสุด ${age(also.oldest_request)}` : "");
  }
  if (key === "queued") return outcome.count ? `เข้าคิวแล้ว · เก่าสุด ${age(outcome.oldest)}` : "เข้าคิวแล้ว";
  return OUTCOMES[key][1];
}

function render() {
  const data = state.data;
  sourceList.replaceChildren();
  outcomeList.replaceChildren();
  const sources = groupedSources(data);
  state.sources = sources;
  if (!sources.length) {
    const empty = el("li", "", "ไม่มีเหตุการณ์ในช่วงนี้");
    empty.style.color = "var(--muted)";
    sourceList.append(empty);
  }
  for (const item of sources) {
    const [name, kind, color, initials] = sourceMeta(item.source, item);
    const li = el("li");
    const button = el("button", "af-item");
    button.type = "button";
    button.dataset.source = item.source;
    const badge = el("span", "badge", initials);
    badge.style.background = color;
    const text = el("span");
    const strong = el("strong", "", name);
    const desc = el("small", "source-desc", kind);
    desc.title = kind;
    const small = el("small", "source-count", `${fmt(item.total)} เหตุการณ์`);
    small.dataset.base = small.textContent;
    text.className = "source-text";
    text.append(strong, desc, small);
    button.append(badge, text, el("span", "anchor"));
    button.setAttribute("aria-label", `${name} (${kind}) ${fmt(item.total)} เหตุการณ์`);
    bind(button, { type: "source", key: item.source });
    li.append(button);
    sourceList.append(li);
  }
  for (const outcome of data.outcomes) {
    const [label, , color] = OUTCOMES[outcome.key];
    const li = el("li");
    const button = el("button", "af-item" + (outcome.count ? "" : " is-zero"));
    button.type = "button";
    button.dataset.outcome = outcome.key;
    const bar = el("span", "bar");
    bar.style.background = color;
    const num = el("span", "num", fmt(outcome.count));
    num.dataset.base = num.textContent;
    num.style.color = outcome.count ? color : "";
    const text = el("span");
    const sub = el("small", "", outcomeSub(outcome.key, outcome, data));
    sub.title = sub.textContent;
    button.title = sub.textContent ? `${label}: ${sub.textContent}` : label;
    text.append(el("span", "label", label), sub);
    button.append(el("span", "anchor"), bar, num, text);
    bind(button, { type: "outcome", key: outcome.key });
    li.append(button);
    outcomeList.append(li);
  }
  totalEl.textContent = fmt(data.total);
  const also = data.also;
  alsoEl.textContent = `ช่วงเดียวกัน: คนตรวจทาน ${fmt(also.reviews)} · แคมเปญที่เคลื่อนไหว ${fmt(also.campaigns)} · เคสหลักฐานใหม่ ${fmt(also.cases)}`;
  draw();
  applyFocus();
}

function point(node, side) {
  const box = node.getBoundingClientRect();
  const base = stage.getBoundingClientRect();
  return { x: (side === "right" ? box.right : box.left) - base.left, y: box.top + box.height / 2 - base.top };
}

function svg(tag, attrs, parent = links) {
  const node = document.createElementNS(svgNS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  parent.append(node);
  return node;
}

// A soft band whose opacity rises toward the engine, so many alerts read as a
// wide funnel into it, with a thin crisp line on top that carries the colour.
function gradient(defs, id, x1, x2, color, from, to) {
  const g = svg("linearGradient", { id, gradientUnits: "userSpaceOnUse", x1, y1: 0, x2, y2: 0 }, defs);
  svg("stop", { offset: "0", "stop-color": color, "stop-opacity": from }, g);
  svg("stop", { offset: "1", "stop-color": color, "stop-opacity": to }, g);
  return `url(#${id})`;
}

function flow(defs, key, attrs, d, x1, x2, n, width, color, bandColor, toward) {
  const [from, to] = toward === "in" ? [0.04, 0.32] : [0.3, 0.12];
  const ribbon = svg("path", {
    d, class: "ribbon", stroke: gradient(defs, `g-${key}`, x1, x2, bandColor, from, to),
    "stroke-width": width(n), "data-width": width(n), ...attrs,
  });
  const line = svg("path", {
    id: `p-${key}`, d, class: "line", stroke: n ? color : cssVar("--link"), "stroke-width": n ? 1.4 : 1,
    ...(n ? {} : { "stroke-dasharray": "2 5" }), ...attrs,
  });
  state.paths.push({ key, ribbon, line, n, color, attrs });
  return line;
}

function dot(key, n, color, attrs, total) {
  if (!motionOn() || !n) return;
  const duration = 7 - 3 * Math.min(1, Math.sqrt(n / Math.max(total, 1)));
  const c = svg("circle", { r: "1.8", fill: color, class: "dot", ...attrs });
  const move = svg("animateMotion", {
    dur: `${duration.toFixed(2)}s`, begin: `-${(Math.random() * duration).toFixed(2)}s`, repeatCount: "indefinite",
  }, c);
  svg("mpath", { href: `#p-${key}` }, move);
}

function draw() {
  links.replaceChildren();
  state.paths = [];
  const data = state.data;
  if (!data || getComputedStyle(links).display === "none") return;
  const base = stage.getBoundingClientRect();
  links.setAttribute("viewBox", `0 0 ${base.width} ${base.height}`);
  const defs = svg("defs", {});
  const core = document.querySelector(".af-core").getBoundingClientRect();
  const cx = core.left + core.width / 2 - base.left;
  const cy = core.top + core.height / 2 - base.top;
  const outer = core.width / 2;
  // Lines end under the dial's arc ring.
  const inner = core.width * 0.42;
  const total = Math.max(data.total, 1);
  const width = (n) => (n ? 2 + 26 * Math.sqrt(n / total) : 0);
  state.width = width;
  // Where the lines meet the engine they stack into one band.
  const band = (widths) => {
    const gap = 2;
    const height = widths.reduce((sum, w) => sum + Math.max(w, 2), 0) + gap * (widths.length - 1);
    const scale = Math.min(1, (core.height * 0.7) / Math.max(height, 1));
    let y = cy - (height * scale) / 2;
    return widths.map((w) => {
      const at = y + (Math.max(w, 2) * scale) / 2;
      y += (Math.max(w, 2) + gap) * scale;
      return at;
    });
  };

  if (stacked.matches) {
    drawStacked(defs, base, core, total);
    links.append(liveLayer);
    return;
  }

  const sourceY = band(state.sources.map((item) => width(item.total)));
  state.sources.forEach((item, i) => {
    const anchor = sourceList.querySelector(`[data-source="${CSS.escape(item.source)}"] .anchor`);
    const a = point(anchor, "right");
    const edge = cx - outer - 10;
    const by = sourceY[i];
    const mid = a.x + (edge - a.x) * 0.55;
    const color = sourceMeta(item.source, item)[2];
    const attrs = { "data-source": item.source };
    const d = `M${a.x},${a.y} C${mid},${a.y} ${mid},${by} ${edge},${by} L${cx - inner},${by}`;
    flow(defs, `s${i}`, attrs, d, a.x, cx - inner, item.total, width, color, "#94a3b8", "in");
    dot(`s${i}`, item.total, color, attrs, total);
  });

  const outcomeY = band(data.outcomes.map((outcome) => width(outcome.count)));
  data.outcomes.forEach((outcome, j) => {
    const anchor = outcomeList.querySelector(`[data-outcome="${outcome.key}"] .anchor`);
    const b = point(anchor, "left");
    const edge = cx + outer + 10;
    const ay = outcomeY[j];
    const mid = edge + (b.x - edge) * 0.45;
    const color = OUTCOMES[outcome.key][2];
    const attrs = { "data-outcome": outcome.key };
    const d = `M${cx + inner},${ay} L${edge},${ay} C${mid},${ay} ${mid},${b.y} ${b.x},${b.y}`;
    flow(defs, `o${j}`, attrs, d, cx + inner, b.x, outcome.count, width, color, outcome.count ? color : cssVar("--link"), "out");
    dot(`o${j}`, outcome.count, color, attrs, total);
  });
  links.append(liveLayer);
}

// Phones: sources, engine and outcomes stack in one column. Lines run down a
// gutter on the left: each sensor's line joins the gutter and turns into the
// engine's upper left; each outcome's line leaves its lower left and drops down
// the gutter to its row. Outer lines turn last, so no two lines cross.
const stacked = matchMedia("(max-width: 860px)");
stacked.addEventListener("change", () => redraw());

function drawStacked(defs, base, coreBox, total) {
  const data = state.data;
  const width = (n) => (n ? 1.5 + 7 * Math.sqrt(n / total) : 0);
  state.width = width;
  const top = coreBox.top - base.top;
  const left = coreBox.left - base.left;
  const cy = top + coreBox.height / 2;
  const cx = left + coreBox.width / 2;
  const inner = coreBox.width * 0.36;
  const gutter = Math.max(8, outcomeList.getBoundingClientRect().left - base.left - 6);
  const lane = (k, count) => 4 + (gutter - 8) * (count > 1 ? k / (count - 1) : 0.5);
  const slots = (count, from, to) => Array.from({ length: count }, (_, k) => (count > 1 ? from + ((to - from) * k) / (count - 1) : (from + to) / 2));
  const edge = left + coreBox.width * 0.12;

  const sources = state.sources;
  const inY = slots(sources.length, cy - coreBox.height * 0.08, cy - coreBox.height * 0.3);
  sources.forEach((item, i) => {
    const anchor = sourceList.querySelector(`[data-source="${CSS.escape(item.source)}"] .anchor`);
    const a = point(anchor, "left");
    const x = lane(i, sources.length);
    const y = inY[i];
    const r = Math.min(14, Math.abs(y - a.y) / 2);
    const color = sourceMeta(item.source, item)[2];
    const attrs = { "data-source": item.source };
    const d = `M${a.x},${a.y} L${x + r},${a.y} Q${x},${a.y} ${x},${a.y + r} L${x},${y - r} Q${x},${y} ${x + r},${y} L${edge},${y} L${cx - inner},${y}`;
    flow(defs, `s${i}`, attrs, d, a.x, cx - inner, item.total, width, color, "#94a3b8", "in");
    dot(`s${i}`, item.total, color, attrs, total);
  });

  const outcomes = data.outcomes;
  const outY = slots(outcomes.length, cy + coreBox.height * 0.3, cy + coreBox.height * 0.08);
  outcomes.forEach((outcome, j) => {
    const anchor = outcomeList.querySelector(`[data-outcome="${outcome.key}"] .anchor`);
    const b = point(anchor, "left");
    const x = lane(outcomes.length - 1 - j, outcomes.length);
    const y = outY[j];
    const r = Math.min(14, Math.abs(b.y - y) / 2);
    const color = OUTCOMES[outcome.key][2];
    const attrs = { "data-outcome": outcome.key };
    const d = `M${cx - inner},${y} L${edge},${y} L${x + r},${y} Q${x},${y} ${x},${y + r} L${x},${b.y - r} Q${x},${b.y} ${x + r},${b.y} L${b.x},${b.y}`;
    flow(defs, `o${j}`, attrs, d, cx - inner, b.x, outcome.count, width, color, outcome.count ? color : cssVar("--link"), "out");
    dot(`o${j}`, outcome.count, color, attrs, total);
  });
}

// Every few seconds one path lights up and a comet runs along it, cycling
// through the paths that carry alerts. Paused while a person hovers or picks one.
function spotlight() {
  if (!motionOn() || state.focus || document.hidden || !state.paths?.length) return;
  const live = state.paths.filter((p) => p.n);
  if (!live.length) return;
  state.spot = ((state.spot ?? -1) + 1) % live.length;
  const pick = live[state.spot];
  for (const p of state.paths) {
    p.line.classList.toggle("spot", p === pick);
    p.ribbon.classList.toggle("spot", p === pick);
  }
  const comet = svg("circle", { r: "4", fill: pick.color, class: "comet", style: `color:${pick.color}`, ...pick.attrs });
  const move = svg("animateMotion", { dur: "1.8s", begin: "indefinite", fill: "freeze" }, comet);
  svg("mpath", { href: `#${pick.line.id}` }, move);
  move.beginElement();
  setTimeout(() => {
    comet.remove();
    pick.line.classList.remove("spot");
    pick.ribbon.classList.remove("spot");
  }, 2600);
}
setInterval(spotlight, 3200);

function bind(button, focus) {
  const enter = () => { if (!state.locked) setFocus(focus); };
  const leave = () => { if (!state.locked) setFocus(null); };
  button.addEventListener("mouseenter", enter);
  button.addEventListener("mouseleave", leave);
  button.addEventListener("focus", enter);
  button.addEventListener("blur", leave);
  button.addEventListener("click", () => {
    const same = state.focus && state.focus.type === focus.type && state.focus.key === focus.key;
    state.locked = !(same && state.locked);
    setFocus(state.locked ? focus : null);
  });
}

function setFocus(focus) {
  state.focus = focus;
  applyFocus();
  syncFeedFilter();
}

function applyFocus() {
  const data = state.data;
  if (!data) return;
  const focus = state.focus;
  stage.classList.toggle("is-focus", Boolean(focus));
  const byKey = Object.fromEntries(state.sources.map((s) => [s.source, s]));
  const related = { source: new Set(), outcome: new Set() };
  if (focus?.type === "source") {
    related.source.add(focus.key);
    for (const [k, v] of Object.entries(byKey[focus.key]?.outcomes || {})) if (v) related.outcome.add(k);
  } else if (focus?.type === "outcome") {
    related.outcome.add(focus.key);
    for (const s of state.sources) if (s.outcomes[focus.key]) related.source.add(s.source);
  }
  for (const node of links.children) {
    const s = node.getAttribute("data-source");
    const o = node.getAttribute("data-outcome");
    const keep = !focus || (s ? related.source.has(s) : related.outcome.has(o));
    if (keep) node.removeAttribute("data-dim");
    else node.setAttribute("data-dim", "");
    if (!node.classList?.contains("ribbon") || !state.width) continue;
    let n = null;
    if (focus?.type === "source" && o) n = byKey[focus.key]?.outcomes[o] || 0;
    if (focus?.type === "outcome" && s) n = byKey[s]?.outcomes[focus.key] || 0;
    node.setAttribute("stroke-width", n === null ? node.getAttribute("data-width") : state.width(n));
  }
  for (const button of sourceList.querySelectorAll("[data-source]")) {
    const key = button.dataset.source;
    button.classList.toggle("is-related", related.source.has(key));
    button.classList.toggle("is-active", focus?.type === "source" && focus.key === key);
    const small = button.querySelector(".source-count");
    small.textContent = focus?.type === "outcome"
      ? `${fmt(byKey[key].outcomes[focus.key] || 0)} จาก ${fmt(byKey[key].total)} ไปที่ผลนี้`
      : small.dataset.base;
  }
  for (const button of outcomeList.querySelectorAll("[data-outcome]")) {
    const key = button.dataset.outcome;
    button.classList.toggle("is-related", related.outcome.has(key));
    button.classList.toggle("is-active", focus?.type === "outcome" && focus.key === key);
    const num = button.querySelector(".num");
    num.textContent = focus?.type === "source" ? fmt(byKey[focus.key]?.outcomes[key] || 0) : num.dataset.base;
  }
  totalEl.textContent = focus?.type === "source" ? fmt(byKey[focus.key]?.total) : fmt(data.total);
}

function showStatus() {
  const live = state.live ? ` · สด ${state.live.toLocaleTimeString("th-TH")}` : "";
  statusEl.textContent = `${WINDOW_TEXT[state.window]} · อัปเดต ${state.loaded.toLocaleTimeString("th-TH")}${live}`;
}

async function load() {
  statusEl.classList.remove("err");
  state.lastLoad = Date.now();
  try {
    const response = await fetch(new URL(`alert-flow?window=${state.window}`, api), { signal: AbortSignal.timeout(20000) });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    state.data = await response.json();
    render();
    state.loaded = new Date();
    showStatus();
  } catch (error) {
    statusEl.classList.add("err");
    statusEl.textContent = `โหลดข้อมูลไม่ได้ (${error.message})`;
  }
}

for (const button of document.querySelectorAll("[data-window]")) {
  button.setAttribute("aria-pressed", String(button.dataset.window === state.window));
  button.addEventListener("click", () => {
    state.window = button.dataset.window;
    state.focus = null;
    state.locked = false;
    for (const b of document.querySelectorAll("[data-window]")) b.setAttribute("aria-pressed", String(b === button));
    const url = new URL(location.href);
    url.searchParams.set("window", state.window);
    history.replaceState(null, "", url);
    load();
    feed.seen = new Set();
    if (!syncFeedFilter()) loadFeed();
  });
}
applyMotion();
motionButton.addEventListener("click", () => {
  localStorage.setItem("af-motion", motionOn() ? "off" : "on");
  applyMotion();
  draw();
  applyFocus();
  AlertHud.restart();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && state.locked) { state.locked = false; setFocus(null); }
});
applyTheme();
const redraw = () => { draw(); applyFocus(); };
themeButton.addEventListener("click", () => {
  localStorage.setItem("af-theme", theme() === "dark" ? "light" : "dark");
  applyTheme();
  redraw();
  AlertHud.restyle();
  hudUpdate();
});
// Redraw whenever the stage changes size: the window, the fonts arriving, the layout.
let resizeTimer;
new ResizeObserver(() => { clearTimeout(resizeTimer); resizeTimer = setTimeout(redraw, 120); }).observe(stage);
setInterval(() => { if (!document.hidden) load(); }, 60000);
load();

// Live dots. Every few seconds the page asks what changed since its last
// question: incidents that arrived (a dot from the sensor into the engine) and
// incidents that reached an outcome (a dot from the engine to that outcome).
// The faint looping dots stay underneath as background.
const POLL_MS = 4000;
const MAX_DOTS = 24;      // per poll, so a burst cannot flood the page
const PER_GROUP = 4;      // dots for one sensor or one outcome in one poll
const flying = [];

function livePath(kind, key) {
  const attr = kind === "in" ? "data-source" : "data-outcome";
  let path = links.querySelector(`path.line[${attr}="${CSS.escape(key)}"]`);
  // Sensors beyond the top few share the "+N other sources" line.
  if (!path && kind === "in" && state.sources?.some((s) => s.source === "__more" && s.members.includes(key))) {
    path = links.querySelector('path.line[data-source="__more"]');
  }
  return path;
}

function launch(kind, groups) {
  if (!motionOn() || !groups.length) return;
  // If frames are not being drawn (a background window), do not pile dots up.
  let budget = Math.min(MAX_DOTS, 3 * MAX_DOTS - flying.length);
  for (const group of groups) {
    const key = kind === "in" ? group.source : group.outcome;
    const color = kind === "in" ? sourceMeta(key, {})[2] : OUTCOMES[key]?.[2];
    if (!color || !livePath(kind, key)) continue;
    const dots = Math.min(group.n, PER_GROUP, budget);
    if (dots <= 0) break;
    budget -= dots;
    for (let k = 0; k < dots; k++) {
      const c = svg("circle", { r: "3.4", fill: color, class: "live-dot", style: `color:${color};display:none` }, liveLayer);
      let label = null;
      if (k === 0 && group.n > dots) {
        label = svg("text", { class: "live-label", fill: color, style: "display:none" }, liveLayer);
        label.textContent = `×${fmt(group.n)}`;
      }
      // Spread a poll's dots over the time until the next poll.
      flying.push({ kind, key, c, label, start: performance.now() + (Math.random() * POLL_MS * 0.8), dur: 2200 });
    }
    if (budget <= 0) break;
  }
  if (flying.length) requestAnimationFrame(fly);
}

function arrive(dot) {
  if (dot.kind === "in") AlertHud.kick();
  const target = dot.kind === "in"
    ? document.querySelector(".af-core")
    : outcomeList.querySelector(`[data-outcome="${CSS.escape(dot.key)}"]`);
  if (!target) return;
  target.classList.remove("af-hit");
  void target.offsetWidth; // restart the pulse
  target.classList.add("af-hit");
  clearTimeout(target.hitTimer);
  target.hitTimer = setTimeout(() => target.classList.remove("af-hit"), 700);
}

function fly(now) {
  for (let k = flying.length - 1; k >= 0; k--) {
    const dot = flying[k];
    const path = livePath(dot.kind, dot.key);
    const t = (now - dot.start) / dot.dur;
    if (!path || t >= 1) {
      if (path) arrive(dot);
      dot.c.remove();
      dot.label?.remove();
      flying.splice(k, 1);
      continue;
    }
    const visible = t >= 0;
    dot.c.style.display = visible ? "" : "none";
    if (dot.label) dot.label.style.display = visible ? "" : "none";
    if (!visible) continue;
    const eased = t < 0.5 ? 2 * t * t : 1 - 2 * (1 - t) * (1 - t);
    const p = path.getPointAtLength(eased * path.getTotalLength());
    dot.c.setAttribute("cx", p.x);
    dot.c.setAttribute("cy", p.y);
    dot.c.toggleAttribute("data-dim", path.hasAttribute("data-dim"));
    if (dot.label) {
      dot.label.setAttribute("x", p.x + 6);
      dot.label.setAttribute("y", p.y - 6);
    }
  }
  if (flying.length) requestAnimationFrame(fly);
}

// Numbers follow the dots: once some have landed, fetch the totals again,
// at most every 10 seconds.
function refreshSoon() {
  if (state.refreshTimer) return;
  const wait = Math.max(3000, 10000 - (Date.now() - (state.lastLoad || 0)));
  state.refreshTimer = setTimeout(() => { state.refreshTimer = null; load(); }, wait);
}

async function poll() {
  if (document.hidden) return;
  const query = new URLSearchParams({ window: state.window });
  if (state.cursor) {
    query.set("i", state.cursor.i);
    query.set("d", state.cursor.d);
    query.set("t", state.cursor.t);
  }
  try {
    const response = await fetch(new URL(`alert-flow/events?${query}`, api), { signal: AbortSignal.timeout(10000) });
    if (!response.ok) return;
    const events = await response.json();
    state.cursor = events.cursor;
    state.live = new Date();
    if (state.loaded) showStatus();
    if (events.reset || !state.data) return;
    launch("in", events.arrived);
    launch("out", events.settled);
    hudNote(events);
    if (events.arrived.length || events.settled.length) {
      refreshSoon();
      feedSoon();
    }
  } catch {
    // Keep the cursor; the next poll asks again.
  }
}
setInterval(poll, POLL_MS);
poll();

// The engine dial shows what the system is doing now, from the live events:
// an outcome that just landed outranks AI work, which outranks new arrivals.
// A state holds for at least 5 seconds unless a higher one comes in.
const HUD_TEXT = {
  watching: "เฝ้าระวัง · ไม่มีเหตุการณ์ใหม่",
  incoming: "กำลังรับเหตุการณ์ใหม่",
  analyzing: "AI กำลังวิเคราะห์",
  degraded: "AI วิเคราะห์ไม่จบ",
  contained: "ระบบเพิ่งบล็อกหรือหน่วงสำเร็จ",
  needs_you: "มีคำขอใหม่รอคุณอนุมัติ",
};
const HUD_RANK = ["watching", "incoming", "analyzing", "degraded", "contained", "needs_you"];
const AI_DONE = new Set(["no_action", "proposed_only", "policy_stopped"]);
const hud = { recent: [], state: "watching", since: 0, el: document.getElementById("af-state") };

function hudNote(events) {
  const at = Date.now();
  for (const g of events.arrived) hud.recent.push({ k: "in", n: g.n, at });
  for (const g of events.settled) hud.recent.push({ k: g.outcome, n: g.n, at });
  hudUpdate();
}

function hudUpdate() {
  const now = Date.now();
  hud.recent = hud.recent.filter((e) => now - e.at <= 60000);
  const sum = (ms, test) => hud.recent.reduce((s, e) => s + (now - e.at <= ms && test(e.k) ? e.n : 0), 0);
  const perMin = sum(60000, (k) => k === "in");
  const queued = state.data?.outcomes.find((o) => o.key === "queued")?.count || 0;
  let next = "watching";
  if (sum(15000, (k) => k === "needs_you")) next = "needs_you";
  else if (sum(15000, (k) => k === "contained")) next = "contained";
  else if (sum(15000, (k) => k === "ai_skipped")) next = "degraded";
  else if (sum(12000, (k) => AI_DONE.has(k)) || queued > 0) next = "analyzing";
  else if (sum(10000, (k) => k === "in")) next = "incoming";
  if (next !== hud.state && now - hud.since < 5000 && HUD_RANK.indexOf(next) < HUD_RANK.indexOf(hud.state)) next = hud.state;
  if (next !== hud.state) { hud.state = next; hud.since = now; }
  AlertHud.set(hud.state, Math.min(1, Math.log10(1 + perMin) / 2));
  const meta = AlertHud.STATES[hud.state];
  document.getElementById("af-engine").style.setProperty("--hud", theme() === "dark" ? meta.dark : meta.light);
  let text = HUD_TEXT[hud.state];
  if (hud.state === "analyzing" && queued) text += ` · คิว ${fmt(queued)}`;
  else if (perMin && hud.state !== "watching") text += ` · ${fmt(perMin)}/นาที`;
  if (hud.el.textContent !== text) hud.el.textContent = text;
  hud.el.title = "ขั้นตอน: AI วิเคราะห์ → Policy → คนอนุมัติ";
}
AlertHud.init(document.getElementById("af-hud"), { motion: motionOn, dark: () => theme() === "dark" });
setInterval(hudUpdate, 1000);
hudUpdate();

// Incoming alerts: the newest alerts, newest first, with what the system did
// with each one so far. New rows flash in; the pause button freezes the list.
const SEVERITY = {
  critical: ["Crit", "#dc2626"],
  high: ["High", "#ea580c"],
  medium: ["Medium", "#a16207"],
  low: ["Low", "#2563eb"],
};
const STATUS = {
  contained: "บล็อกแล้ว",
  needs_you: "รออนุมัติ",
  declined: "คนปฏิเสธ",
  action_failed: "ทำไม่สำเร็จ",
  expired: "หมดอายุ",
  policy_stopped: "Policy ไม่ให้ทำ",
  no_action: "ไม่ต้องทำอะไร",
  proposed_only: "เสนอ ไม่มีคำขอ",
  ai_skipped: "AI ไม่จบ",
  queued: "รอ AI",
  not_picked: "ไม่ได้เข้าคิว",
};
const feedList = document.getElementById("af-feed-list");
const feedSub = document.getElementById("af-feed-sub");
const feedLive = document.getElementById("af-live");
const pauseButton = document.getElementById("af-pause");
const feed = { severity: "all", waf: false, paused: false, seen: new Set(), timer: null, busy: false };

function alertRow(item, fresh) {
  const li = el("li");
  const row = el("button", "af-alert" + (fresh ? " is-new" : ""));
  row.type = "button";
  row.dataset.alert = item.alert_id;
  row.setAttribute("aria-haspopup", "dialog");
  row.addEventListener("click", () => openDetail(item, row));
  const [, , srcColor, initials] = sourceMeta(item.source, {});
  const [sevLabel, sevColor] = SEVERITY[item.severity] || SEVERITY.low;
  const top = el("div", "af-alert-top");
  const src = el("span", "src", initials);
  src.style.background = srcColor;
  src.title = item.source;
  const sev = el("span", "sev", sevLabel);
  sev.style.setProperty("--sev", sevColor);
  const time = el("time", "", new Date(item.at).toLocaleTimeString("th-TH", { hour12: false }));
  time.dateTime = item.at;
  time.title = new Date(item.at).toLocaleString("th-TH");
  top.append(src, sev, time);
  const title = el("div", "af-alert-title", item.title);
  title.title = item.title;
  const foot = el("div", "af-alert-foot");
  const name = SOURCES[item.source]?.[0] || item.source;
  const status = el("span", "status", STATUS[item.outcome] || item.outcome);
  status.style.setProperty("--tone", OUTCOMES[item.outcome]?.[2] || "#94a3b8");
  status.title = OUTCOMES[item.outcome]?.[0] || "";
  foot.append(el("span", "", name), el("code", "", item.alert_id), status);
  row.append(top, title);
  // A CrowdSec alert (a WAF block above all): who sent which request.
  const req = item.request;
  if (req || (item.source === "crowdsec" && item.source_ip)) {
    const line = el("div", "af-alert-req");
    if (req?.country) {
      const cc = el("span", "cc", req.country);
      cc.title = countryName(req.country);
      line.append(cc);
    }
    if (item.source_ip) line.append(el("span", "ip", item.source_ip));
    if (req?.method) line.append(el("span", "method", req.method));
    if (req?.uri) line.append(el("span", "uri", req.uri));
    line.title = [item.source_ip, req?.method, req?.host ? `${req.host}${req?.uri || ""}` : req?.uri].filter(Boolean).join(" ");
    row.append(line);
  }
  row.append(foot);
  if (detail.dialog.open && detail.alertId === item.alert_id) row.setAttribute("aria-current", "true");
  li.append(row);
  return li;
}

// A sensor or an outcome clicked on the flow (and so locked) narrows the list.
// Returns true when the filter changed and the list was reloaded.
function syncFeedFilter() {
  const next = state.locked && state.focus ? { ...state.focus } : null;
  const same = (next?.type ?? null) === (feed.filter?.type ?? null) && (next?.key ?? null) === (feed.filter?.key ?? null);
  if (same) return false;
  feed.filter = next;
  const chip = document.getElementById("af-filter");
  chip.hidden = !next;
  if (next) {
    const name = next.type === "source"
      ? sourceMeta(next.key, state.sources.find((s) => s.source === next.key) || {})[0]
      : OUTCOMES[next.key]?.[0] || next.key;
    document.getElementById("af-filter-text").textContent = `กรอง: ${next.type === "source" ? "แหล่ง" : "ผลลัพธ์"} ${name}`;
  }
  feed.seen = new Set();
  feedList.replaceChildren(el("li", "af-feed-empty", "กำลังโหลด…"));
  loadFeed();
  return true;
}
document.getElementById("af-filter-clear").addEventListener("click", () => {
  state.locked = false;
  setFocus(null);
});

function filterCount() {
  const f = feed.filter;
  if (!f || !state.data) return null;
  if (f.type === "outcome") return state.data.outcomes.find((o) => o.key === f.key)?.count ?? null;
  return state.sources.find((s) => s.source === f.key)?.total ?? null;
}

async function loadFeed() {
  if (feed.busy) { feed.again = true; return; }
  if (feed.paused || document.hidden) return;
  feed.busy = true;
  feed.again = false;
  try {
    const query = new URLSearchParams({ window: state.window, severity: feed.severity });
    const f = feed.filter;
    if (f?.type === "source") {
      const group = state.sources.find((s) => s.source === f.key);
      for (const key of group?.members || [f.key]) query.append("source", key);
    }
    if (f?.type === "outcome") query.set("outcome", f.key);
    if (feed.waf) query.set("kind", "waf");
    const response = await fetch(new URL(`alert-flow/recent?${query}`, api), { signal: AbortSignal.timeout(15000) });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    const first = feed.seen.size === 0;
    const rows = data.items.map((item) => alertRow(item, !first && !feed.seen.has(item.id)));
    feed.seen = new Set(data.items.map((item) => item.id));
    if (!rows.length) {
      const text = feed.waf
        ? `WAF ไม่ได้บล็อก request ใดใน ${WINDOW_TEXT[state.window]} ลองเปลี่ยนช่วงเป็น 7 วัน หรือทั้งหมด`
        : feed.filter ? "ไม่มี alert ที่ตรงกับตัวกรองในช่วงนี้" : "ยังไม่มี alert ในช่วงนี้";
      rows.push(el("li", "af-feed-empty", text));
    }
    feedList.replaceChildren(...rows);
    // Counts by severity come with the list, except for an outcome filter:
    // then the outcome's total comes from the flow itself.
    let shown = null;
    if (data.counts) shown = feed.severity === "all" ? data.counts.all : data.counts[feed.severity];
    else if (feed.severity === "all" && !feed.waf) shown = filterCount();
    const lead = shown === null ? `ล่าสุด ${fmt(data.items.length)} รายการ` : `${fmt(shown)} รายการ`;
    feedSub.textContent = `${feed.waf ? "WAF บล็อก " : ""}${lead} ใน ${WINDOW_TEXT[state.window]} · ใหม่สุดอยู่บน · สถานะคือสิ่งที่ระบบทำแล้ว`;
    for (const button of document.querySelectorAll("[data-severity]")) {
      const key = button.dataset.severity;
      const n = data.counts && (key === "all" ? data.counts.all : data.counts[key]);
      button.title = data.counts ? `${fmt(n)} รายการ` : "";
    }
  } catch (error) {
    feedSub.textContent = `โหลดรายการไม่ได้ (${error.message})`;
  } finally {
    feed.busy = false;
    if (feed.again) loadFeed();
  }
}

// Detail view: click an alert to see its evidence, the AI's analysis, the
// requests made for it and where it ended up.
const EXECUTION = {
  model: "AI วิเคราะห์เอง",
  copied_from_representative: "ใช้ผลจากเหตุการณ์ตัวแทนที่รูปแบบเดียวกัน",
  skipped_daily_limit: "ข้าม: ติดโควตา AI รายวัน",
  timeout: "ข้าม: AI ตอบไม่ทันเวลา",
  invalid_answer: "ข้าม: AI ตอบผิดรูปแบบ",
  lost_from_queue: "ข้าม: หลุดจากคิวนานเกินไป",
  skipped_own_infrastructure: "ไม่ส่ง AI: ต้นทางเป็นเครื่องของเราเอง",
  retro_hunt: "ไม่ใช้ AI: ค้นจากประวัติด้วยโค้ด",
};
const DECISION_STATUS = {
  pending_approval: "รออนุมัติ",
  awaiting_second_approval: "รอผู้อนุมัติคนที่สอง",
  executing: "กำลังดำเนินการ",
  executed: "ดำเนินการแล้ว",
  failed: "ล้มเหลว",
  execution_unknown: "ไม่รู้ผล",
  rejected: "ไม่อนุมัติ",
  expired: "หมดอายุ",
};
const detail = {
  dialog: document.getElementById("af-detail"),
  body: document.getElementById("af-detail-body"),
  alertId: null,
};

function when(iso) {
  return iso ? new Date(iso).toLocaleString("th-TH", { hour12: false }) : "–";
}
function facts(rows) {
  const dl = el("dl", "af-facts");
  for (const [label, value, mono] of rows) {
    if (value === undefined || value === null || value === "") continue;
    dl.append(el("dt", "", label), el("dd", mono ? "mono" : "", String(value)));
  }
  return dl;
}
function section(title, ...children) {
  const box = el("section", "af-detail-section");
  box.append(el("h3", "", title), ...children);
  return box;
}

let regionNames = null;
function countryName(code) {
  try {
    regionNames ||= new Intl.DisplayNames(["th"], { type: "region" });
    return regionNames.of(code) || code;
  } catch {
    return code;
  }
}

// The AI's reasoning and its remediation steps, in Thai or English (a tab,
// remembered). New analyses carry both languages; for an older one the
// missing parts are written once when it is opened (a logged-in person only,
// since it spends an LLM call) and kept for everyone after.
const LANGS = { th: "ไทย", en: "English" };
// Whether the identifiers the AI cites were in the evidence (app/grounding.py).
function groundingText(g) {
  if (!g || !g.status) return "";
  if (g.status === "nothing_to_check") return "ไม่ได้อ้าง IP, CVE, path หรือเลขกฎ";
  if (g.status === "supported") return `พบในหลักฐานครบ ${fmt(g.checked)} รายการ`;
  return `ไม่พบในหลักฐาน ${fmt(g.unsupported_count)} จาก ${fmt(g.checked)}: ${g.unsupported.map((c) => c.value).join(", ")}`;
}

function aiText(alertId, analysis) {
  const box = el("div", "af-ai-text");
  const tabs = el("div", "af-lang-tabs");
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", "ภาษา");
  const pane = el("div", "af-lang-pane");
  pane.setAttribute("role", "tabpanel");
  let lang = localStorage.getItem("af-lang") === "en" ? "en" : "th";
  let status = "";
  const buttons = Object.entries(LANGS).map(([key, label]) => {
    const b = el("button", "", label);
    b.type = "button";
    b.setAttribute("role", "tab");
    b.addEventListener("click", () => { lang = key; localStorage.setItem("af-lang", key); paint(); });
    return [key, b];
  });
  tabs.append(...buttons.map(([, b]) => b));
  function paint() {
    for (const [key, b] of buttons) b.setAttribute("aria-selected", String(key === lang));
    const th = lang === "th";
    const reasoning = th ? analysis.reasoning_th : analysis.reasoning;
    const fix = (th ? analysis.remediation_th : analysis.remediation) || [];
    pane.lang = lang;
    pane.replaceChildren(
      el("h4", "", th ? "เหตุผล" : "Reasoning"),
      reasoning ? el("p", "", reasoning) : el("p", "af-muted", status || "—"),
      el("h4", "", th ? "คำแนะนำในการแก้ไข" : "How to fix"),
    );
    if (fix.length) {
      const ol = el("ol", "af-fix");
      for (const step of fix) ol.append(el("li", "", step));
      pane.append(ol);
    } else {
      pane.append(el("p", "af-muted", status || "—"));
    }
    pane.append(el("p", "af-fix-note", th
      ? "คำแนะนำนี้ AI เขียนจากหลักฐานใน alert · ระบบไม่ได้ทำตามให้อัตโนมัติ ตรวจสอบก่อนลงมือ"
      : "Written by the AI from the alert's evidence. Nothing here runs automatically; check before acting."));
  }
  box.append(tabs, pane);
  const missing = !analysis.reasoning_th || !analysis.remediation?.length || !analysis.remediation_th?.length;
  if (missing) {
    status = "กำลังให้ AI เขียน…";
    explain(alertId).then((got) => {
      Object.assign(analysis, got);
      status = "";
    }).catch((error) => {
      status = error.message;
    }).finally(paint);
  }
  paint();
  return box;
}

// Updates waiting to be installed (daily check on the server). Shown only to a
// signed-in user; anyone else gets 401/403 and sees nothing.
async function loadUpdates() {
  const box = document.getElementById("af-updates");
  const headers = { "X-EdgeGuard-Request": "1" };
  const key = sessionStorage.getItem("opkey");
  if (key && key !== "@session") headers["X-Operation-Key"] = key;
  let data;
  try {
    const response = await fetch(new URL("alert-flow/updates", api), { headers, credentials: "same-origin" });
    if (!response.ok) return;
    data = await response.json();
  } catch {
    return;
  }
  // A new major line alone (Wazuh 5 while 4.x is still patched) is no reason to nag.
  const waiting = data.items.filter((x) => x.state === "update");
  if (!waiting.length && !data.stale) { box.hidden = true; return; }
  box.replaceChildren();
  const details = el("details");
  const when = data.checked_at ? new Date(data.checked_at).toLocaleString("th-TH", { dateStyle: "medium", timeStyle: "short" }) : "–";
  // A failed backup or log check is not an update: name it first, or it hides behind the count.
  const updates = waiting.filter((x) => x.kind !== "backup" && x.kind !== "audit").length;
  const parts = [];
  if (waiting.some((x) => x.kind === "audit")) parts.push("⚠ บันทึกการอนุมัติและการบล็อกตรวจไม่ผ่าน");
  if (waiting.some((x) => x.kind === "backup")) parts.push("⚠ การสำรองข้อมูลมีปัญหา");
  if (updates) parts.push(`มีอัปเดตที่ควรติดตั้ง ${updates} รายการ`);
  details.append(el("summary", "", waiting.length
    ? `${parts.join(" · ")} · ตรวจล่าสุด ${when}`
    : `ตัวตรวจอัปเดตไม่ได้รันมาเกิน 3 วัน · ตรวจล่าสุด ${when}`));
  const list = el("ul");
  for (const x of data.items.filter((y) => y.state === "update" || y.state === "major")) {
    const target = x.state === "major" ? `มีรุ่นหลักใหม่ ${x.major} (ยังไม่จำเป็นต้องย้าย)` : x.latest ? `${x.current} → ${x.latest}` : x.current;
    list.append(el("li", x.state, `${x.name}: ${target}${x.note ? ` · ${x.note}` : ""}`));
  }
  details.append(list, el("p", "af-muted", "ระบบตรวจทุกวันแต่ไม่ติดตั้งเอง ผู้ดูแลเลือกเวลาอัปเดตเอง"));
  box.append(details);
  box.hidden = false;
}
loadUpdates();

function authHeaders() {
  const headers = { "X-EdgeGuard-Request": "1" };
  const key = sessionStorage.getItem("opkey");
  if (key && key !== "@session") headers["X-Operation-Key"] = key;
  return headers;
}

const AUTO_ACTION = { temporary_ip_block: "บล็อก IP", rate_limit: "จำกัดอัตรา request" };

// Actions the policy ran with no human (DEFENSE_AUTO_EXECUTE). Shown to signed-in
// users for the last 7 days; one still in force can be lifted at once.
async function loadAutoActions() {
  const box = document.getElementById("af-auto");
  let data;
  try {
    const response = await fetch(new URL("alert-flow/auto-actions", api), { headers: authHeaders(), credentials: "same-origin" });
    if (!response.ok) return;
    data = await response.json();
  } catch {
    return;
  }
  if (!data.items.length) { box.hidden = true; return; }
  const open = box.querySelector("details")?.open;
  box.replaceChildren();
  const details = el("details");
  details.open = Boolean(open ?? data.active);
  details.append(el("summary", "", data.active
    ? `ระบบดำเนินการเองอยู่ ${data.active} รายการ · 7 วันล่าสุด ${data.items.length} รายการ`
    : `ระบบดำเนินการเอง 7 วันล่าสุด ${data.items.length} รายการ (หมดเวลาแล้วทั้งหมด)`));
  const list = el("ul");
  const fmt = (t) => new Date(t).toLocaleString("th-TH", { dateStyle: "short", timeStyle: "short" });
  for (const x of data.items) {
    const li = el("li", x.active ? "active" : "");
    const state = x.status === "reverted" ? "ยกเลิกแล้ว" : x.status === "failed" ? "ล้มเหลว" : x.active ? `ถึง ${fmt(x.ends)}` : "หมดเวลาแล้ว";
    li.append(el("span", "", `${fmt(x.at)} · ${AUTO_ACTION[x.action] || x.action} `), el("code", "", x.target), el("span", "af-muted", ` · ${state}`));
    if (x.report_id) {
      const report = el("a", "", "ดูรายงาน");
      report.href = "reports#" + Number(x.report_id);
      li.append(report);
    }
    if (x.active) {
      const button = el("button", "", "ยกเลิกทันที");
      button.type = "button";
      button.addEventListener("click", () => revertAuto(x, button));
      li.append(button);
    }
    list.append(li);
  }
  details.append(list, el("p", "af-muted", data.auto_execute
    ? "ระบบบล็อกเองได้เฉพาะ IP ที่ไม่เคยใช้งานแอปจริง นานสุด 15 นาที IP ในไทยหรือไม่ทราบประเทศใช้การจำกัดอัตราแทน"
    : "ตอนนี้ปิดการดำเนินการอัตโนมัติอยู่ (DEFENSE_AUTO_EXECUTE=false)"));
  box.append(details);
  box.hidden = false;
}

async function revertAuto(item, button) {
  if (!confirm(`ยกเลิก${AUTO_ACTION[item.action] || item.action}ของ ${item.target} ตอนนี้เลยไหม?`)) return;
  button.disabled = true;
  button.textContent = "กำลังยกเลิก…";
  try {
    const response = await fetch(new URL(`decisions/${item.id}/revert`, api), {
      method: "POST", headers: { ...authHeaders(), "Content-Type": "application/json" }, credentials: "same-origin",
      body: JSON.stringify({ reason: "ยกเลิกจากหน้า Alert Flow" }),
    });
    if (!response.ok) {
      const detail = response.status === 403 ? "ต้องเป็นผู้มีสิทธิ์ responder" : (await response.json().catch(() => ({}))).detail || response.status;
      button.textContent = `ยกเลิกไม่สำเร็จ: ${detail}`;
      return;
    }
  } catch {
    button.textContent = "ยกเลิกไม่สำเร็จ: เชื่อมต่อไม่ได้";
    return;
  }
  loadAutoActions();
}
loadAutoActions();
setInterval(loadAutoActions, 60000);

async function explain(alertId) {
  const headers = { "X-EdgeGuard-Request": "1" };
  const key = sessionStorage.getItem("opkey");
  if (key && key !== "@session") headers["X-Operation-Key"] = key;
  let response;
  try {
    response = await fetch(new URL(`alert-flow/incident/${encodeURIComponent(alertId)}/explain`, api), {
      method: "POST", headers, credentials: "same-origin", signal: AbortSignal.timeout(120000),
    });
  } catch {
    throw new Error("AI เขียนไม่สำเร็จ (เชื่อมต่อไม่ได้หรือใช้เวลานานเกินไป)");
  }
  if (response.status === 401 || response.status === 403) throw new Error("ยังไม่มี · เข้าสู่ระบบที่ Dashboard ก่อน แล้วเปิดรายการนี้อีกครั้งเพื่อให้ AI เขียน");
  if (response.status === 429) throw new Error("ยังไม่มี · โควตา LLM ของวันนี้หมดแล้ว");
  if (!response.ok) throw new Error(`AI เขียนไม่สำเร็จ (HTTP ${response.status}) · ลองเปิดใหม่ภายหลัง`);
  const data = await response.json();
  return { reasoning_th: data.reasoning_th, remediation: data.remediation, remediation_th: data.remediation_th };
}

// Everything the same IP sent through the gateway around the alert (Traefik's
// access log): what it tried, and whether anything answered with content.
function trafficSection(data) {
  const t = data.traffic;
  const items = t.items;
  const time = (iso) => new Date(iso).toLocaleTimeString("th-TH", { hour12: false });
  const day = (iso) => new Date(iso).toLocaleDateString("th-TH", { day: "numeric", month: "short" });
  const first = items[0].at, last = items[items.length - 1].at;
  const span = day(first) === day(last) ? `${day(first)} ${time(first)}–${time(last)}` : `${day(first)} ${time(first)} – ${day(last)} ${time(last)}`;
  const codes = Object.entries(t.statuses).map(([code, n]) => `${code} × ${fmt(n)}`).join(" · ");
  const served = items.filter((r) => r.status >= 200 && r.status < 300).length;
  const summary = el("p", "af-traffic-sum",
    `${fmt(t.total)} request · ${span} · ${fmt(t.paths)} path ไม่ซ้ำ · สถานะ ${codes}`);
  const parts = [summary];
  parts.push(el("p", served ? "af-traffic-warn" : "af-muted af-traffic-note", served
    ? `มี ${fmt(served)} request ที่ได้ 2xx (มีเนื้อหาตอบกลับ) · ควรตรวจว่า path นั้นเปิดเผยอะไรหรือไม่`
    : "ไม่มี request ไหนได้เนื้อหาตอบกลับ (ไม่มีสถานะ 2xx)"));
  const wrap = el("div", "af-traffic-wrap");
  const table = el("table", "af-traffic");
  const head = el("tr");
  for (const h of ["เวลา", "Method", "Path", "สถานะ", "แอป"]) head.append(el("th", "", h));
  table.append(el("thead"), el("tbody"));
  table.tHead.append(head);
  for (const r of items) {
    const tr = el("tr");
    if (r.status >= 200 && r.status < 300) tr.className = "ok";
    else if (r.status === 403) tr.className = "blocked";
    const at = el("td", "", time(r.at));
    at.title = new Date(r.at).toLocaleString("th-TH");
    const path = el("td", "path", r.path);
    path.title = `${r.host}${r.path}`;
    tr.append(at, el("td", "", r.method), path, el("td", "code", String(r.status || "–")), el("td", "app", r.router || "–"));
    table.tBodies[0].append(tr);
  }
  wrap.append(table);
  parts.push(wrap);
  if (t.total > items.length) parts.push(el("p", "af-muted af-traffic-note", `แสดง ${fmt(items.length)} รายการแรกจาก ${fmt(t.total)}`));
  parts.push(el("p", "af-muted af-traffic-note", `จาก log ของ Traefik ช่วง ±${t.span_hours} ชม. รอบเวลาที่เกิด alert · log เก่าถูกลบตามรอบ alert เก่าอาจไม่มีข้อมูลส่วนนี้`));
  return section(`Request จาก IP นี้ (${fmt(t.total)})`, ...parts);
}

// CVEs named in the alert, with what is known here: CISA's known-exploited
// list and EPSS. CVSS is not kept locally, so each id links to NVD.
function cveSection(data) {
  const list = el("ul", "af-cves");
  for (const c of data.cves) {
    const li = el("li");
    const head = el("div", "af-cve-head");
    const link = el("a", "af-cve-id", c.cve);
    link.href = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.cve)}`;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.title = "ดูคะแนน CVSS และรายละเอียดที่ NVD";
    head.append(link);
    let level, tone;
    if (c.known_exploited) { level = c.ransomware ? "วิกฤต · ใช้ในแรนซัมแวร์" : "สูง · ถูกโจมตีจริงแล้ว"; tone = "#ef4444"; }
    else if (typeof c.epss === "number" && c.epss >= 0.1) { level = "สูง · มีโอกาสถูกโจมตี"; tone = "#f97316"; }
    else if (typeof c.epss === "number") { level = "ต่ำ · โอกาสถูกโจมตีน้อย"; tone = "#64748b"; }
    else { level = "ยังไม่มีข้อมูลในเครื่อง"; tone = "#64748b"; }
    const badge = el("span", "af-cve-level", level);
    badge.style.setProperty("--tone", tone);
    head.append(badge);
    li.append(head);
    const rows = [];
    if (c.known_exploited) {
      rows.push(["CISA KEV", [c.vendor, c.product].filter(Boolean).join(" ") + (c.title ? ` — ${c.title}` : "")]);
      if (c.kev_added) rows.push(["เข้ารายการเมื่อ", new Date(c.kev_added).toLocaleDateString("th-TH")]);
      if (c.required_action) rows.push(["สิ่งที่ควรทำ", c.required_action]);
    }
    if (typeof c.epss === "number") {
      rows.push(["EPSS", `${(Math.floor(c.epss * 10000) / 100).toFixed(2)}% โอกาสถูกโจมตีใน 30 วัน · สูงกว่า ${(Math.floor(c.epss_percentile * 1000) / 10).toFixed(1)}% ของ CVE ทั้งหมด`]);
    }
    if (rows.length) li.append(facts(rows));
    list.append(li);
  }
  const note = el("p", "af-muted af-cve-note",
    "ระดับนี้มาจากรายการ CVE ที่ถูกโจมตีจริงของ CISA และคะแนน EPSS ที่เก็บไว้ในเครื่อง ไม่ใช่ CVSS · การพบ CVE ใน log หมายถึงมีคนลองโจมตีช่องโหว่นี้ ไม่ได้แปลว่าระบบเรามีช่องโหว่นั้น");
  return section(`CVE ที่เกี่ยวข้อง (${data.cves.length})`, list, note);
}

function renderDetail(data) {
  const parts = [];
  const outcome = OUTCOMES[data.outcome];
  const status = el("div", "af-detail-outcome");
  status.style.setProperty("--tone", outcome?.[2] || "#94a3b8");
  const explain = { needs_you: "มีคำขอดำเนินการรอคนอนุมัติ", queued: "อยู่ในคิว รอ AI วิเคราะห์" };
  status.append(el("strong", "", outcome?.[0] || data.outcome), el("span", "", explain[data.outcome] || outcome?.[1] || ""));
  parts.push(status);
  parts.push(facts([
    ["เวลา", when(data.created_at)],
    ["Alert ID", data.alert_id, true],
    ["แหล่ง", `${SOURCES[data.source]?.[0] || data.source} · ${data.kind}`],
    ["ระดับ", SEVERITY[data.severity]?.[0] || data.severity],
    ["IP ต้นทาง", data.request ? "" : data.source_ip, true],
    ["เข้าคิว AI", data.queued_at ? when(data.queued_at) : ""],
    ["วิเคราะห์เมื่อ", data.analyzed_at ? when(data.analyzed_at) : ""],
  ]));

  const req = data.request;
  if (req) {
    const url = el("p", "af-req-url");
    if (req.method) url.append(el("span", "method", req.method));
    url.append(el("code", "", `${req.host || ""}${req.uri || ""}`));
    parts.push(section(data.kind === "waf" ? "Request ที่ WAF บล็อก" : "Request ที่ทำให้เกิด alert", url, facts([
      ["IP ต้นทาง", data.source_ip, true],
      ["ประเทศ", req.country ? `${countryName(req.country)} (${req.country})` : ""],
      ["ผู้ให้บริการ", req.provider],
      ["อุปกรณ์", req.device ? `${req.device} (ตาม User-Agent ซึ่งผู้ส่งตั้งเองได้)` : ""],
      ["Host", req.host, true],
      ["กฎที่จับได้", req.rule, true],
      ["ข้อความกฎ", req.message],
      ["ส่วนที่จับได้", req.zone, true],
      ["ข้อมูลที่ตรงกฎ", req.data, true],
      ["User-Agent", req.user_agent, true],
    ])));
  }

  if (data.cves?.length) parts.push(cveSection(data));
  if (data.traffic?.total) parts.push(trafficSection(data));

  const analysis = data.analysis;
  if (analysis) {
    const action = analysis.recommended_action || {};
    const prov = analysis.execution_provenance || {};
    const how = EXECUTION[prov.execution] || prov.execution || "";
    const copied = prov.execution === "copied_from_representative" && prov.representative_incident_id
      ? ` (#${prov.representative_incident_id})` : "";
    const actionText = !action.action_type || action.action_type === "none"
      ? "ไม่ต้องตอบโต้"
      : [action.action_type, action.target, action.duration_seconds ? `${fmt(action.duration_seconds)} วินาที` : ""].filter(Boolean).join(" · ");
    const children = [facts([
      ["ประเภทการโจมตี", analysis.attack_type],
      ["AI ให้ระดับ", analysis.severity],
      ["ความมั่นใจ", typeof analysis.confidence === "number" ? `${Math.round(analysis.confidence * 100)}%` : ""],
      ["ข้อเสนอ", actionText],
      ["ให้คนตรวจ", analysis.needs_human_review ? "ใช่" : ""],
      ["ตรวจการอ้างหลักฐาน", groundingText(analysis.grounding)],
      ["ที่มาของผล", how + copied],
    ])];
    if (analysis.reasoning) children.push(aiText(data.alert_id, analysis));
    parts.push(section("ผลวิเคราะห์ของ AI", ...children));
  } else {
    parts.push(section("ผลวิเคราะห์ของ AI", el("p", "af-muted", data.queued_at ? "อยู่ในคิว รอ AI วิเคราะห์" : "ยังไม่ได้ส่งให้ AI")));
  }

  if (data.decisions.length) {
    const list = el("ol", "af-decisions");
    for (const d of data.decisions) {
      const li = el("li");
      const head = el("div", "af-decision-head");
      head.append(
        el("strong", "", [d.action, d.target].filter(Boolean).join(" · ")),
        el("span", "status", DECISION_STATUS[d.status] || d.status),
      );
      li.append(head, facts([
        ["สร้างเมื่อ", when(d.created_at)],
        ["Policy", [d.policy_verdict, d.policy_reason].filter(Boolean).join(" — ")],
        ["ระยะเวลา", d.duration_seconds ? `${fmt(d.duration_seconds)} วินาที` : ""],
        ["ตัดสินโดย", d.decided_by],
        ["ดำเนินการเมื่อ", d.executed_at ? when(d.executed_at) : ""],
        ["ผล", d.result],
      ]));
      list.append(li);
    }
    parts.push(section(`คำขอดำเนินการ (${data.decisions.length})`, list));
  }

  const raw = el("details", "af-raw");
  raw.append(el("summary", "", "หลักฐานดิบ (JSON)"), el("pre", "", JSON.stringify(data.event, null, 2)));
  parts.push(raw);
  detail.body.replaceChildren(...parts);
}

async function openDetail(item, row) {
  detail.alertId = item.alert_id;
  for (const r of feedList.querySelectorAll("[aria-current]")) r.removeAttribute("aria-current");
  row.setAttribute("aria-current", "true");
  const [, , srcColor, initials] = sourceMeta(item.source, {});
  const badge = document.getElementById("af-detail-src");
  badge.textContent = initials;
  badge.style.background = srcColor;
  const sev = document.getElementById("af-detail-sev");
  sev.textContent = SEVERITY[item.severity]?.[0] || item.severity;
  sev.style.setProperty("--sev", SEVERITY[item.severity]?.[1] || "#94a3b8");
  document.getElementById("af-detail-title").textContent = item.title;
  detail.body.replaceChildren(el("p", "af-muted", "กำลังโหลด…"));
  if (!detail.dialog.open) detail.dialog.showModal();
  try {
    const response = await fetch(new URL(`alert-flow/incident/${encodeURIComponent(item.alert_id)}`, api), { signal: AbortSignal.timeout(15000) });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    if (detail.alertId === item.alert_id) renderDetail(data);
  } catch (error) {
    if (detail.alertId === item.alert_id) detail.body.replaceChildren(el("p", "af-error", `โหลดรายละเอียดไม่ได้ (${error.message})`));
  }
}
document.getElementById("af-detail-close").addEventListener("click", () => detail.dialog.close());
// A click on the backdrop closes it, like Esc.
detail.dialog.addEventListener("click", (event) => { if (event.target === detail.dialog) detail.dialog.close(); });
detail.dialog.addEventListener("close", () => {
  for (const r of feedList.querySelectorAll("[aria-current]")) r.removeAttribute("aria-current");
  feedList.querySelector(`[data-alert="${CSS.escape(detail.alertId || "")}"]`)?.focus();
  detail.alertId = null;
});

// Shortly after a poll brings new events, fetch the list again.
function feedSoon() {
  // Filtering by outcome over 7 days or everything takes a few seconds on the
  // database; then the list keeps to its 30-second refresh.
  if (feed.filter?.type === "outcome" && state.window !== "24h") return;
  if (feed.timer) return;
  feed.timer = setTimeout(() => { feed.timer = null; loadFeed(); }, 1500);
}

for (const button of document.querySelectorAll("[data-severity]")) {
  button.addEventListener("click", () => {
    feed.severity = button.dataset.severity;
    for (const b of document.querySelectorAll("[data-severity]")) b.setAttribute("aria-pressed", String(b === button));
    feed.seen = new Set();
    loadFeed();
  });
}
const wafButton = document.getElementById("af-waf");
wafButton.addEventListener("click", () => {
  feed.waf = !feed.waf;
  wafButton.setAttribute("aria-pressed", String(feed.waf));
  feed.seen = new Set();
  loadFeed();
});
pauseButton.addEventListener("click", () => {
  feed.paused = !feed.paused;
  pauseButton.setAttribute("aria-pressed", String(feed.paused));
  pauseButton.textContent = feed.paused ? "▶" : "❚❚";
  pauseButton.title = feed.paused ? "เล่นรายการต่อ" : "หยุดรายการชั่วคราว";
  feedLive.textContent = feed.paused ? "หยุดอยู่" : "สด";
  feedLive.classList.toggle("is-paused", feed.paused);
  if (!feed.paused) loadFeed();
});
setInterval(loadFeed, 30000);
loadFeed();
