/* Ask-AI page. Answers and alert text are untrusted: everything is written with
 * textContent, never as HTML. The conversation lives in this tab only. */
(() => {
  const $ = (id) => document.getElementById(id);
  const MAX_EARLIER = 4;
  const EXAMPLES = [
    "วันนี้มีการโจมตีอะไรบ้าง",
    "ใน 7 วันที่ผ่านมา IP ไหนโจมตีเรามากที่สุด",
    "ระบบบล็อกใครไปบ้างใน 7 วันนี้ เพราะอะไร",
    "มีอะไรที่ฉันต้องอนุมัติไหม",
  ];
  const OUTCOME = {
    contained: "บล็อกหรือจำกัดแล้ว", needs_you: "รออนุมัติ", declined: "คนปฏิเสธ",
    action_failed: "สั่งแล้วไม่สำเร็จ", expired: "คำขอหมดอายุ", policy_stopped: "policy ไม่ให้ทำ",
    no_action: "ไม่ต้องทำอะไร", proposed_only: "AI เสนอเท่านั้น", ai_skipped: "AI ไม่ได้วิเคราะห์",
    queued: "รอ AI", not_picked: "ไม่ได้ส่งให้ AI",
  };
  const ERRORS = [
    [/chat daily limit/i, "วันนี้ถามครบจำนวนที่ตั้งไว้แล้ว ลองใหม่หลัง 07:00 น."],
    [/LLM daily limit/i, "โควตา AI ของวันนี้หมดแล้ว ลองใหม่หลัง 07:00 น."],
    [/cooling down/i, "AI เพิ่งขัดข้อง ระบบพักการเรียกไว้ ลองใหม่ในอีกสักครู่"],
    [/too long/i, "ค้นนานเกินไป ลองระบุช่วงเวลาให้สั้นลง"],
    [/no usable answer/i, "AI ตอบมาในรูปแบบที่ใช้ไม่ได้ ลองถามใหม่อีกครั้ง"],
    [/unreachable/i, "ติดต่อ AI ไม่ได้ในตอนนี้ ลองใหม่ในอีกสักครู่"],
    [/login required/i, "ต้องเข้าสู่ระบบก่อนถาม กดปุ่ม LOGIN มุมบน"],
    [/cannot do this/i, "บัญชีนี้ไม่มีสิทธิ์ใช้แชต ต้องเป็น analyst ขึ้นไป"],
  ];
  const known = (text) => ERRORS.find(([pattern]) => pattern.test(text))?.[1];
  const earlier = [];
  let busy = false;
  let turns = 0;

  function node(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }

  function show(turn, ref) {
    const item = $(`t${turn}-${ref}`);
    if (!item) return;
    item.closest("details").open = true;
    item.parentElement.querySelectorAll(".shown").forEach((x) => x.classList.remove("shown"));
    item.classList.add("shown");
    item.scrollIntoView({ block: "center" });
  }

  // "[A3]", "[A1, A2]" and "[A1-A4]" become buttons that open the alert below the answer.
  function line(target, text, turn, refs) {
    for (const part of text.replace(/\*\*|`/g, "").split(/(\[A\d{1,3}(?:\s*[,–-]\s*A\d{1,3})*\])/)) {
      if (!/^\[A\d/.test(part)) target.append(part);
      else
        for (const [name] of part.matchAll(/A\d+|[–-]/g)) {
          if (!refs.has(name)) { target.append(/\d/.test(name) ? `[${name}]` : "–"); continue; }
          const button = node("button", "ref", name);
          button.type = "button";
          button.setAttribute("aria-label", "ดูเหตุการณ์ " + name);
          button.addEventListener("click", () => show(turn, name));
          target.append(button);
        }
    }
  }

  function write(box, text, turn, refs) {
    let list = null;
    for (const raw of text.split(/\n+/)) {
      const bullet = raw.match(/^\s*(?:[-*•]|\d+[.)])\s+(.*)/);
      if (!raw.trim()) continue;
      if (bullet) {
        if (!list) box.append((list = node("ul")));
        const item = node("li");
        line(item, bullet[1], turn, refs);
        list.append(item);
      } else {
        list = null;
        const p = node("p");
        line(p, raw, turn, refs);
        box.append(p);
      }
    }
  }

  function evidence(result, turn) {
    const box = node("details", "evidence");
    const s = result.searched;
    const period = typeof s === "string" ? "เหตุการณ์ที่ระบุ" : `${s.from} ถึง ${s.to} น.`;
    const total = Number(result.matching).toLocaleString();
    box.append(node("summary", "", `ค้น ${period} · พบ ${total} เหตุการณ์` +
      (result.alerts.length ? ` · AI อ่านรายละเอียด ${result.alerts.length} รายการ` : "")));
    if (typeof s !== "string") {
      const only = [
        s.sensors !== "all" && "เซนเซอร์ " + s.sensors.join(", "),
        s.severities !== "all" && "ระดับ " + s.severities.join(", "),
        s.words.length && "คำค้น " + s.words.join(", "),
        s.ips.length && "IP " + s.ips.join(", "),
        s.cves.length && s.cves.join(", "),
      ].filter(Boolean);
      if (only.length) box.append(node("p", "", "เฉพาะ " + only.join(" · ")));
    }
    const list = node("ol");
    for (const a of result.alerts) {
      const item = node("li");
      item.id = `t${turn}-${a.ref}`;
      const meta = node("div", "meta");
      meta.append(node("b", "", a.ref), node("span", "", a.time + " น."), node("span", "", a.source),
        node("span", "sev-" + a.severity, a.severity));
      if (a.source_ip) meta.append(node("span", "", a.source_ip));
      meta.append(node("span", "", OUTCOME[a.outcome] || a.outcome));
      item.append(meta);
      if (a.attack_type) item.append(node("div", "", a.attack_type));
      if (a.analysis) item.append(node("div", "", a.analysis + (a.analysis.length >= 400 ? "…" : "")));
      item.append(node("div", "meta", a.alert_id));
      list.append(item);
    }
    box.append(list);
    return box;
  }

  // Straight from CrowdSec, not from the AI: is the address blocked right now?
  function current(box, result) {
    if (!result.asked_ips.length) return;
    const p = node("p", "turn-current");
    const lines = result.in_force.status !== "ok"
      ? ["สถานะบล็อกตอนนี้: อ่านจาก CrowdSec ไม่ได้"]
      : result.in_force.asked_about.map((x) => `ตอนนี้ ${x.ip}: ` +
          (x.until ? `${x.state === "blocked" ? "ถูกบล็อก" : "ถูกจำกัดความเร็ว"} ถึง ${x.until} น.` : "ไม่ได้ถูกบล็อก"));
    p.textContent = lines.join("\n");
    box.append(p);
  }

  // The server sends one JSON object a line: "found", "text" pieces, then "done" or "error".
  async function* steps(response) {
    const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
    let rest = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return;
      const lines = (rest + value).split("\n");
      rest = lines.pop();
      for (const text of lines) if (text) yield JSON.parse(text);
    }
  }

  async function explain(response) {
    const text = await response.text().catch(() => "");
    if (known(text)) return known(text);
    // The gateway's WAF reads questions too, and answers 403 with its own page.
    if (response.status === 403)
      return "WAF ของเราบล็อกคำถามนี้ เพราะมีข้อความคล้ายการโจมตี ลองถามด้วยคำธรรมดา ไม่ต้องใส่โค้ดหรือ path";
    return "ถามไม่สำเร็จ (HTTP " + response.status + ")";
  }

  async function ask(question) {
    if (busy || !question) return;
    if (!window.EdgeAuth.isOperator()) return window.EdgeAuth.login();
    busy = true;
    const turn = ++turns;
    state();
    $("intro").hidden = true;
    $("newChat").hidden = false;
    $("log").append(node("div", "turn-question", question));
    const box = node("div", "turn-answer");
    const status = node("p", "waiting", "กำลังแปลคำถามเป็นการค้นหา");
    const draft = node("div");
    // Screen readers get the finished answer once, not every piece of it.
    box.setAttribute("aria-busy", "true");
    box.append(status, draft);
    $("log").append(box);
    box.scrollIntoView({ block: "end" });
    let failure = "";
    let text = "";
    let result = null;
    const top = () => box.previousElementSibling.scrollIntoView({ block: "start" });
    try {
      const response = await fetch("api/v1/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/x-ndjson" },
        body: JSON.stringify({ question, earlier: earlier.slice(-MAX_EARLIER) }),
      });
      if (!response.ok) failure = await explain(response);
      else {
        for await (const step of steps(response)) {
          if (step.step === "found") {
            status.textContent = step.matching
              ? `พบ ${step.matching.toLocaleString()} เหตุการณ์ กำลังเรียบเรียงคำตอบ`
              : "ไม่พบเหตุการณ์ที่ตรงกัน กำลังเรียบเรียงคำตอบ";
          } else if (step.step === "text") {
            // Scroll once, then leave the page still for the person who is reading.
            if (!text) { status.textContent = "กำลังเขียน · ยังไม่ได้ตรวจหลักฐาน"; top(); }
            text += step.text;
            draft.replaceChildren();
            write(draft, text, turn, new Set());
          } else if (step.step === "restart") {
            text = "";
            draft.replaceChildren();
            status.textContent = "คำตอบแรกใช้ไม่ได้ กำลังเขียนใหม่";
          } else if (step.step === "error") {
            failure = known(step.detail) || "ถามไม่สำเร็จ ลองใหม่อีกครั้ง";
          } else if (step.step === "done") result = step.result;
        }
        if (!result && !failure) failure = "การเชื่อมต่อขาดก่อนตอบจบ ลองถามใหม่อีกครั้ง";
      }
      if (result) {
        box.replaceChildren();
        write(box, result.answer, turn, new Set(result.alerts.map((a) => a.ref)));
        if (result.unsupported.length)
          box.append(node("p", "turn-warning", "ตรวจสอบก่อนเชื่อ: AI อ้างถึง " + result.unsupported.join(", ") +
            " ซึ่งไม่มีในข้อมูลที่ค้นได้"));
        current(box, result);
        box.append(evidence(result, turn));
        earlier.push({ question, answer: result.answer });
      }
    } catch {
      failure = "เชื่อมต่อเซิร์ฟเวอร์ไม่ได้ ตรวจอินเทอร์เน็ตแล้วลองใหม่";
    }
    if (failure) {
      box.classList.add("failed");
      box.replaceChildren(node("p", "", failure));
      if (!$("question").value) $("question").value = question;
    }
    box.removeAttribute("aria-busy");
    busy = false;
    state();
    if (failure || !text) top();
    $("question").focus({ preventScroll: true });
  }

  function state() {
    const signedIn = window.EdgeAuth.isOperator();
    $("send").disabled = busy;
    $("send").textContent = busy ? "รอสักครู่" : signedIn ? "ส่ง" : "เข้าสู่ระบบ";
    $("formNote").textContent = signedIn
      ? "คำถามจะส่งให้ AI ภายนอก (xKiro) โดยปิดบัง IP ภายในและรหัสผ่านก่อน อย่าพิมพ์ชื่อเครื่องหรือข้อมูลลับ"
      : "ต้องเข้าสู่ระบบก่อนถาม";
  }

  function submit() {
    const field = $("question");
    const question = field.value.trim();
    if (!question && window.EdgeAuth.isOperator()) return field.focus();
    if (!window.EdgeAuth.isOperator()) return window.EdgeAuth.login();
    if (busy) return;
    field.value = "";
    grow();
    ask(question);
  }
  function grow() {
    const field = $("question");
    field.style.height = "auto";
    field.style.height = field.scrollHeight + 2 + "px";
  }

  for (const text of EXAMPLES) {
    const button = node("button", "", text);
    button.type = "button";
    button.addEventListener("click", () => ask(text));
    $("examples").append(button);
  }
  $("chatForm").addEventListener("submit", (event) => { event.preventDefault(); submit(); });
  $("question").addEventListener("input", grow);
  $("question").addEventListener("keydown", (event) => {
    // isComposing: Enter that only confirms a word in an input method
    if (event.key !== "Enter" || event.shiftKey || event.isComposing) return;
    event.preventDefault();
    submit();
  });
  $("newChat").addEventListener("click", () => {
    if (busy) return;
    earlier.length = 0;
    $("log").replaceChildren();
    $("intro").hidden = false;
    $("newChat").hidden = true;
    $("question").focus();
  });
  new MutationObserver(state).observe(document.documentElement, { attributeFilter: ["data-auth"] });
  state();
})();
