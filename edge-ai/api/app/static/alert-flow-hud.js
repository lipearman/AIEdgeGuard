"use strict";

// The engine dial in the middle of Alert Flow: rings, a ring of level bars, a
// radar sweep and a glowing core, drawn on a canvas. Its colour and motion show
// what the system is doing right now (see STATES); alert-flow.js picks the
// state from live events and calls AlertHud.set().
(function () {
  const STATES = {
    watching:  { label: "WATCHING",     dark: "#22d3ee", light: "#0e7490", sweep: false, bars: 0.18 },
    incoming:  { label: "INCOMING",     dark: "#b9dcff", light: "#1d4ed8", sweep: false, bars: 0.75 },
    analyzing: { label: "ANALYZING",    dark: "#fbbf24", light: "#b45309", sweep: true,  bars: 0.45 },
    needs_you: { label: "AWAITING YOU", dark: "#f87171", light: "#dc2626", sweep: true,  bars: 0.35 },
    contained: { label: "CONTAINED",    dark: "#4ade80", light: "#15803d", sweep: true,  bars: 0.5 },
    degraded:  { label: "AI DEGRADED",  dark: "#c084fc", light: "#7e22ce", sweep: true,  bars: 0.3 },
  };
  const BARS = 72;
  const TICKS = 60;

  let canvas, ctx, size = 0, dpr = 1;
  let current = "watching";
  let rgb = [34, 211, 238];
  let target = rgb.slice();
  let level = 0.2;        // 0..1, how busy the system is
  let kick = 0;           // a short burst when an event lands
  let sweepAngle = -Math.PI / 2;
  let last = 0;
  let running = false;
  let motion = () => true;
  let dark = () => true;

  const hex = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
  const rgba = (c, a) => `rgba(${c[0] | 0},${c[1] | 0},${c[2] | 0},${a})`;
  const mix = (a, b, t) => a.map((v, i) => v + (b[i] - v) * t);
  const WHITE = [255, 255, 255];

  function colorFor(key) {
    const s = STATES[key] || STATES.watching;
    return hex(dark() ? s.dark : s.light);
  }

  function resize() {
    const box = canvas.parentElement.getBoundingClientRect();
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    size = Math.max(60, Math.min(box.width, box.height));
    canvas.width = Math.round(size * dpr);
    canvas.height = Math.round(size * dpr);
    canvas.style.width = `${size}px`;
    canvas.style.height = `${size}px`;
    draw(performance.now());
  }

  // Smooth, cheap pseudo-noise for the bars: a few sines per bar.
  function wave(i, t) {
    return (
      0.5 + 0.25 * Math.sin(t * 2.1 + i * 0.7) +
      0.15 * Math.sin(t * 3.7 - i * 1.3) +
      0.1 * Math.sin(t * 7.3 + i * 2.9)
    );
  }

  function draw(now) {
    if (!ctx || !size) return;
    const dt = Math.min(0.1, (now - (last || now)) / 1000);
    last = now;
    const t = now / 1000;
    const moving = motion();
    rgb = mix(rgb, target, moving ? Math.min(1, dt * 4) : 1);
    kick = Math.max(0, kick - dt * 1.6);
    const s = STATES[current] || STATES.watching;
    const isDark = dark();
    const c = size / 2;
    const R = size / 2;
    const col = rgb;
    const lite = isDark ? mix(col, WHITE, 0.55) : col;

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, size, size);
    ctx.lineCap = "round";

    // Outer ticks.
    for (let i = 0; i < TICKS; i++) {
      const a = (i / TICKS) * Math.PI * 2;
      const long = i % 5 === 0;
      const r1 = R * 0.985, r0 = R * (long ? 0.935 : 0.955);
      ctx.strokeStyle = rgba(col, long ? 0.55 : 0.28);
      ctx.lineWidth = long ? 1.4 : 1;
      ctx.beginPath();
      ctx.moveTo(c + Math.cos(a) * r0, c + Math.sin(a) * r0);
      ctx.lineTo(c + Math.cos(a) * r1, c + Math.sin(a) * r1);
      ctx.stroke();
    }

    // Rotating arc segments, with glow.
    const spin = moving ? t * 0.25 : 0;
    ctx.shadowColor = rgba(col, isDark ? 0.9 : 0.4);
    ctx.shadowBlur = isDark ? 10 : 4;
    ctx.lineWidth = Math.max(2, R * 0.035);
    ctx.strokeStyle = rgba(lite, 0.95);
    for (const [from, len] of [[0.05, 0.6], [0.95, 0.35], [1.7, 0.75], [2.9, 0.25], [3.5, 0.9], [4.9, 0.55]]) {
      ctx.beginPath();
      ctx.arc(c, c, R * 0.88, from + spin, from + spin + len);
      ctx.stroke();
    }
    ctx.shadowBlur = 0;

    // Thin rings.
    ctx.lineWidth = 1;
    ctx.strokeStyle = rgba(col, 0.25);
    ctx.beginPath(); ctx.arc(c, c, R * 0.845, 0, Math.PI * 2); ctx.stroke();
    ctx.strokeStyle = rgba(col, 0.35);
    ctx.beginPath(); ctx.arc(c, c, R * 0.32, 0, Math.PI * 2); ctx.stroke();

    // Radar sweep for the working states.
    if (s.sweep) {
      if (moving) sweepAngle += dt * (current === "needs_you" ? 1.2 : 2.2);
      const span = 0.9;
      const g = ctx.createConicGradient
        ? ctx.createConicGradient(sweepAngle - span, c, c)
        : null;
      if (g) {
        g.addColorStop(0, rgba(col, 0));
        g.addColorStop(span / (Math.PI * 2), rgba(col, isDark ? 0.45 : 0.3));
        g.addColorStop(span / (Math.PI * 2) + 0.0001, rgba(col, 0));
        g.addColorStop(1, rgba(col, 0));
        ctx.fillStyle = g;
        ctx.beginPath();
        ctx.moveTo(c, c);
        ctx.arc(c, c, R * 0.66, sweepAngle - span, sweepAngle);
        ctx.closePath();
        ctx.fill();
      }
    }

    // Level bars: their height follows how busy the system is.
    const amp = Math.min(1, s.bars * (0.6 + level) + kick * 0.6);
    // Bars stay inside 0.65R so the labels below and above stay clear.
    const r0 = R * 0.43;
    const maxLen = R * 0.19;
    ctx.lineWidth = Math.max(1.5, R * 0.022);
    ctx.shadowColor = rgba(col, isDark ? 0.8 : 0.3);
    ctx.shadowBlur = isDark ? 6 : 0;
    for (let i = 0; i < BARS; i++) {
      const a = (i / BARS) * Math.PI * 2 - Math.PI / 2;
      const w = moving ? wave(i, t) : 0.5 + 0.3 * Math.sin(i * 1.7);
      const len = R * 0.03 + maxLen * amp * Math.max(0.05, w);
      ctx.strokeStyle = rgba(mix(col, lite, w), 0.55 + 0.45 * w * amp);
      ctx.beginPath();
      ctx.moveTo(c + Math.cos(a) * r0, c + Math.sin(a) * r0);
      ctx.lineTo(c + Math.cos(a) * (r0 + len), c + Math.sin(a) * (r0 + len));
      ctx.stroke();
    }
    ctx.shadowBlur = 0;

    // Dotted inner ring, turning the other way.
    const dots = 48;
    ctx.fillStyle = rgba(col, 0.6);
    for (let i = 0; i < dots; i++) {
      const a = (i / dots) * Math.PI * 2 - (moving ? t * 0.15 : 0);
      ctx.beginPath();
      ctx.arc(c + Math.cos(a) * R * 0.37, c + Math.sin(a) * R * 0.37, Math.max(0.8, R * 0.008), 0, Math.PI * 2);
      ctx.fill();
    }

    // Glowing core that breathes, brighter when an event lands.
    const breathe = moving ? 0.5 + 0.5 * Math.sin(t * 1.8) : 0.5;
    const core = R * (0.15 + 0.025 * breathe + 0.04 * kick);
    const glow = ctx.createRadialGradient(c, c, 0, c, c, core * 2.2);
    if (isDark) {
      glow.addColorStop(0, "rgba(255,255,255,1)");
      glow.addColorStop(0.18, rgba(mix(col, WHITE, 0.7), 0.95));
      glow.addColorStop(0.45, rgba(col, 0.55));
      glow.addColorStop(1, rgba(col, 0));
    } else {
      glow.addColorStop(0, rgba(mix(col, WHITE, 0.6), 1));
      glow.addColorStop(0.3, rgba(col, 0.8));
      glow.addColorStop(1, rgba(col, 0));
    }
    ctx.fillStyle = glow;
    ctx.beginPath(); ctx.arc(c, c, core * 2.2, 0, Math.PI * 2); ctx.fill();

    // A small shield mark in the core.
    const k = R * 0.0042;
    ctx.save();
    ctx.translate(c - 16 * k, c - 18 * k);
    ctx.scale(k, k);
    ctx.strokeStyle = isDark ? "rgba(8,22,40,.55)" : "rgba(255,255,255,.85)";
    ctx.lineWidth = 2.4;
    ctx.lineJoin = "round";
    ctx.stroke(new Path2D("M16 2c4 3 9 5 13 5v9c0 8-5 13-13 18C8 29 3 24 3 16V7c4 0 9-2 13-5Z"));
    ctx.stroke(new Path2D("m10 16 4 4 8-8"));
    ctx.restore();

    // Labels inside the dial, only when there is room for them.
    if (size >= 170) {
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillStyle = rgba(lite, 0.95);
      ctx.font = `600 ${Math.round(R * 0.075)}px "Barlow Condensed", system-ui, sans-serif`;
      ctx.letterSpacing = `${Math.round(R * 0.02)}px`;
      ctx.fillText("EDGE·GUARD", c, c - R * 0.73);
      ctx.font = `700 ${Math.round(R * 0.072)}px "Barlow Condensed", system-ui, sans-serif`;
      ctx.fillText(s.label, c, c + R * 0.71);
      ctx.letterSpacing = "0px";
      ctx.fillStyle = rgba(col, 0.85);
      ctx.font = `500 ${Math.round(R * 0.062)}px ui-monospace, monospace`;
      ctx.fillText(new Date().toLocaleTimeString("en-GB", { hour12: false }), c, c + R * 0.8);
    }
  }

  function loop(now) {
    draw(now);
    if (running && motion()) requestAnimationFrame(loop);
    else running = false;
  }

  function start() {
    if (running || !motion()) { draw(performance.now()); return; }
    running = true;
    requestAnimationFrame(loop);
  }

  window.AlertHud = {
    STATES,
    init(el, opts) {
      canvas = el;
      ctx = canvas.getContext("2d");
      motion = opts.motion;
      dark = opts.dark;
      target = colorFor(current);
      rgb = target.slice();
      new ResizeObserver(resize).observe(canvas.parentElement);
      resize();
      start();
      // Without motion the dial still needs its clock to tick.
      setInterval(() => { if (!running && !document.hidden) draw(performance.now()); }, 1000);
    },
    set(key, busy) {
      if (!STATES[key]) return;
      if (typeof busy === "number") level = Math.max(0, Math.min(1, busy));
      if (key !== current) {
        current = key;
        target = colorFor(key);
      }
      start();
    },
    kick() { kick = 1; start(); },
    restyle() { target = colorFor(current); if (!motion()) rgb = target.slice(); start(); },
    restart: start,
  };
})();
