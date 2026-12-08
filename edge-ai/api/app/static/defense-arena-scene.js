"use strict";

// Canvas choreography from EdgeGuard_Animation_Demo.html. This scene is
// illustrative and never reads or modifies the telemetry below it.
(() => {
  const canvas = document.getElementById("fx");
  const ctx = canvas.getContext("2d");
  const playback = document.getElementById("scenePlayback");
  const shield = document.getElementById("shieldEffects");
  if (!ctx) {
    playback.disabled = true;
    shield.disabled = true;
    return;
  }

  const impact = document.getElementById("impactLabel");
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  const WIDTH = 1672;
  const HEIGHT = 941;
  const TAU = 2 * Math.PI;
  const scenarios = [
    { text: "ATTACK BLOCKED", y: 490, color: "#55eaff", detect: false },
    { text: "INTRUSION DETECTED", y: 455, color: "#ffc36c", detect: true },
    { text: "APPROVAL REQUIRED", y: 530, color: "#ffc36c", detect: true },
  ];
  let clock = 0;
  let lastFrame;
  let frame = 0;
  let nextLaunch = 0.2;
  let nextScenario = 0;
  let beam;
  let burst;
  let onScreen = false;
  let playing = true;
  let shieldEnabled = true;

  const random = (min, max) => min + Math.random() * (max - min);

  function stroke(points, color, width, blur = 0) {
    ctx.beginPath();
    ctx.moveTo(...points[0]);
    for (let i = 1; i < points.length; i++) ctx.lineTo(...points[i]);
    ctx.strokeStyle = color;
    ctx.lineWidth = width;
    ctx.shadowColor = color;
    ctx.shadowBlur = blur;
    ctx.stroke();
    ctx.shadowBlur = 0;
  }

  function glow(x, y, radius, color) {
    const gradient = ctx.createRadialGradient(x, y, 0, x, y, radius);
    gradient.addColorStop(0, color);
    gradient.addColorStop(1, "transparent");
    ctx.fillStyle = gradient;
    ctx.fillRect(x - radius, y - radius, 2 * radius, 2 * radius);
  }

  function project(x, y, z) {
    const scale = 1000 / (1000 + z);
    return [836 + x * scale, 486 + y * scale, scale];
  }

  // These curves follow the routes illustrated on the map in the backdrop.
  const mapRoutes = [
    [[598, 335], [710, 279], [840, 313]],
    [[840, 313], [930, 282], [1042, 371]],
    [[840, 313], [972, 283], [1083, 344]],
    [[1042, 371], [1081, 403], [1086, 466]],
  ];

  function drawMapTraffic(t) {
    ctx.save();
    ctx.globalCompositeOperation = "screen";
    for (const [index, [start, control, end]] of mapRoutes.entries()) {
      const progress = (t * 0.38 + index * 0.21) % 1;
      const points = [];
      for (let i = 0; i <= 12; i++) {
        const p = Math.max(0, progress - 0.18 + i * 0.015);
        const inverse = 1 - p;
        points.push(start.map((value, axis) => inverse ** 2 * value
          + 2 * inverse * p * control[axis] + p ** 2 * end[axis]));
      }
      const opacity = Math.min(progress * 14, (1 - progress) * 14, 1);
      ctx.globalAlpha = opacity;
      stroke(points, "#ff7896", 2.6, 9);
      const [x, y] = points.at(-1);
      glow(x, y, 22, "#ff507bc9");
      ctx.fillStyle = "#fff0f7";
      ctx.beginPath();
      ctx.arc(x, y, 3.8, 0, TAU);
      ctx.fill();
    }
    ctx.restore();
  }

  function drawShield(t) {
    ctx.save();
    ctx.globalCompositeOperation = "screen";
    const alpha = 0.46 + 0.19 * Math.sin(t * 1.9);
    for (let ring = 0; ring < 3; ring++) {
      const angle = t * 0.19 + ring * TAU / 3;
      const points = [];
      for (let step = 0; step <= 96; step++) {
        const phase = step / 96 * TAU;
        const [x, y] = project(
          350 * Math.cos(phase),
          290 * Math.sin(phase) * Math.cos(angle),
          210 * Math.sin(phase) * Math.sin(angle),
        );
        points.push([x, y]);
      }
      stroke(points, `rgba(94,224,255,${alpha * (ring === 0 ? 1 : 0.58)})`, 2, 8);
    }

    for (let i = 0; i < 16; i++) {
      const angle = t * 0.42 + i * TAU / 16;
      const [x, y, scale] = project(
        350 * Math.cos(angle),
        255 * Math.sin(angle) * 0.62,
        210 * Math.sin(angle) * 0.78,
      );
      glow(x, y, 11 * scale, "rgba(106,226,255,.64)");
      ctx.fillStyle = "#c2f7ff";
      ctx.beginPath();
      ctx.arc(x, y, 2.4 * scale, 0, TAU);
      ctx.fill();
    }

    // Scan the blue defender's palm and pulse around the gateway.
    for (let ring = 0; ring < 2; ring++) {
      const radius = 35 + ((t * 55 + ring * 30) % 63);
      const angle = t * 1.6 + ring;
      ctx.beginPath();
      ctx.ellipse(474, 468, radius * 0.46, radius, 0, angle, angle + Math.PI * 1.1);
      ctx.strokeStyle = `rgba(66,219,255,${(1 - radius / 110) * 0.68})`;
      ctx.lineWidth = 2;
      ctx.shadowColor = "#28cfff";
      ctx.shadowBlur = 12;
      ctx.stroke();
    }
    ctx.shadowBlur = 0;
    for (const phase of [0, 0.5]) {
      const pulse = (t * 0.72 + phase) % 1;
      ctx.beginPath();
      ctx.ellipse(835, 605, 75 + 100 * pulse, 15 + 26 * pulse, 0, 0, TAU);
      ctx.strokeStyle = `rgba(81,229,255,${0.86 * (1 - pulse)})`;
      ctx.lineWidth = 3.4;
      ctx.stroke();
    }
    ctx.restore();
  }

  function beamPoint(shot, progress, offset = 0) {
    const wave = Math.sin(progress * Math.PI);
    return [
      1370 + (shot.x - 1370) * progress,
      480 + (shot.y - 480) * progress + wave * offset
        + Math.sin(progress * 17 + shot.seed) * 3 * wave,
    ];
  }

  function drawBeam(shot) {
    const progress = Math.min(1, (clock - shot.start) / 0.95);
    ctx.save();
    ctx.globalCompositeOperation = "screen";
    for (let strand = 0; strand < 4; strand++) {
      const points = [];
      for (let i = 0; i <= 28; i++) {
        const position = Math.max(0, progress - 0.5) + Math.min(progress, 0.5) * i / 28;
        points.push(beamPoint(shot, position, (strand - 1.5) * 36));
      }
      const bright = strand === 1;
      stroke(points, bright ? "#ff8296" : "rgba(255,54,80,.72)", bright ? 5 : 2, 16);
    }
    const [x, y] = beamPoint(shot, progress);
    glow(x, y, 38, "rgba(255,75,91,.82)");
    ctx.fillStyle = "#ffe4e9";
    ctx.beginPath();
    ctx.arc(x, y, 5.5, 0, TAU);
    ctx.fill();
    ctx.font = "12px monospace";
    ctx.fillStyle = "rgba(255,126,140,.85)";
    for (let i = 1; i < 5; i++) {
      const position = progress - i * 0.08;
      if (position > 0) {
        ctx.fillText(i % 2 ? "01" : "10", ...beamPoint(shot, position, (-1) ** i * 38));
      }
    }
    ctx.restore();
  }

  function hit(shot) {
    const sparks = Array.from({ length: 40 }, (_, index) => {
      const angle = random(0, TAU);
      const speed = random(65, 420);
      return {
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed,
        life: random(0.35, 1.1),
        color: index % 3 === 0 ? "#fff" : shot.scenario.color,
      };
    });
    burst = { ...shot, start: clock, sparks };
    impact.textContent = shot.scenario.text;
    impact.classList.toggle("detect", shot.scenario.detect);
    impact.classList.add("show");
  }

  function drawBurst(effect) {
    const age = clock - effect.start;
    if (age >= 1.2) return;
    const progress = age / 1.2;
    const { x, y, scenario, sparks } = effect;
    ctx.save();
    ctx.globalCompositeOperation = "screen";
    ctx.globalAlpha = (1 - progress) * 0.8;
    glow(x, y, 65 * (1 - progress) + 12, scenario.color);
    ctx.beginPath();
    ctx.ellipse(x, y, 14 + 68 * progress, 20 + 105 * progress, -0.24, 0, TAU);
    ctx.strokeStyle = scenario.color;
    ctx.lineWidth = 2.5 * (1 - progress) + 0.3;
    ctx.shadowColor = scenario.color;
    ctx.shadowBlur = 12;
    ctx.stroke();
    ctx.shadowBlur = 0;
    for (const spark of sparks) {
      if (age >= spark.life) continue;
      ctx.globalAlpha = 1 - age / spark.life;
      const sx = x + spark.vx * age;
      const sy = y + spark.vy * age + 65 * age * age;
      stroke([[sx, sy], [sx - spark.vx * 0.035, sy - spark.vy * 0.035]], spark.color, 1.4, 4);
    }
    ctx.restore();
  }

  function clear() {
    ctx.setTransform(canvas.width / WIDTH, 0, 0, canvas.height / HEIGHT, 0, 0);
    ctx.clearRect(0, 0, WIDTH, HEIGHT);
  }

  function draw() {
    clear();
    const time = motion.matches ? clock * 0.3 : clock;
    if (shieldEnabled) drawShield(time);
    drawMapTraffic(time);
    if (beam) drawBeam(beam);
    if (burst) drawBurst(burst);
    impact.classList.toggle("show", Boolean(burst));
  }

  function step(now) {
    clock += lastFrame === undefined ? 0 : Math.min((now - lastFrame) / 1000, 0.06);
    lastFrame = now;
    if (!motion.matches) advanceSimulation();
    draw();
    frame = requestAnimationFrame(step);
  }

  function advanceSimulation() {
    if (clock >= nextLaunch) {
      const scenario = scenarios[nextScenario];
      beam = {
        scenario, start: clock,
        x: 1150 + random(-18, 18), y: scenario.y + random(-15, 15), seed: random(0, TAU),
      };
      nextLaunch = clock + 3.2;
      nextScenario = (nextScenario + 1) % scenarios.length;
    }
    if (beam && clock - beam.start >= 0.95) {
      hit(beam);
      beam = undefined;
    }
    if (burst && clock - burst.start >= 1.25) {
      burst = undefined;
    }
  }

  function syncPlayback() {
    if (playing && onScreen && !document.hidden) {
      if (!frame) frame = requestAnimationFrame(step);
      return;
    }
    cancelAnimationFrame(frame);
    frame = 0;
    lastFrame = undefined;
  }

  playback.addEventListener("click", () => {
    playing = !playing;
    playback.querySelector("span").textContent = playing ? "Pause animation" : "Play animation";
    playback.querySelector("use").setAttribute("href", playing ? "#icon-pause" : "#icon-play");
    syncPlayback();
  });
  shield.addEventListener("click", () => {
    shieldEnabled = !shieldEnabled;
    shield.setAttribute("aria-pressed", String(shieldEnabled));
    draw();
  });
  new ResizeObserver(([entry]) => {
    const ratio = Math.min(devicePixelRatio || 1, 2);
    canvas.width = Math.max(1, Math.round(entry.contentRect.width * ratio));
    canvas.height = Math.max(1, Math.round(entry.contentRect.height * ratio));
    draw();
  }).observe(canvas);

  new IntersectionObserver(([entry]) => {
    onScreen = entry.isIntersecting;
    syncPlayback();
  }).observe(canvas);
  document.addEventListener("visibilitychange", syncPlayback);
  motion.addEventListener("change", () => {
    beam = undefined;
    burst = undefined;
    impact.classList.remove("show", "detect");
    nextLaunch = clock + 0.2;
    draw();
  });
  syncPlayback();
})();
