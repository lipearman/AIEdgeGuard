/* Reports page: the attack reports the system wrote (app/reports.py). Titles and
 * addresses come from attack records: everything is written with textContent. */
(() => {
  const $ = (id) => document.getElementById(id);
  const api = new URL("api/v1/reports", location.href.replace(/[?#].*$/, ""));
  let items = [];
  let picked = Number(location.hash.slice(1)) || 0;
  let asked = 0;
  let timer = 0;

  function node(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }
  const when = (t) =>
    new Date(t).toLocaleString("th-TH", { timeZone: "Asia/Bangkok", dateStyle: "medium", timeStyle: "short" }) + " น.";
  const keyLogin = () => {
    const key = sessionStorage.getItem("opkey");
    return Boolean(key) && key !== "@session";
  };

  function link(text, id, download) {
    const a = node("a", download ? "" : "main", text);
    a.href = `${api}/${id}/pdf${download ? "?download=true" : ""}`;
    if (!download) { a.target = "_blank"; a.rel = "noopener"; }
    // A named login travels in a cookie. The Operation Key does not, so fetch the file with it.
    a.addEventListener("click", async (event) => {
      if (!keyLogin()) return;
      event.preventDefault();
      const response = await fetch(a.href);
      if (!response.ok) return say("เปิด PDF ไม่ได้ ลองเข้าสู่ระบบใหม่");
      const copy = node("a");
      copy.href = URL.createObjectURL(await response.blob());
      copy.download = `attack-report-${id}.pdf`;
      copy.click();
      setTimeout(() => URL.revokeObjectURL(copy.href), 60000);
    });
    return a;
  }

  function say(text, login) {
    $("status").replaceChildren(text);
    if (!login) return;
    const button = node("button", "", "เข้าสู่ระบบ");
    button.type = "button";
    button.addEventListener("click", () => window.EdgeAuth.login());
    $("status").append(button);
  }

  function pick(id) {
    const x = items.find((i) => i.id === id);
    if (!x) return;
    picked = id;
    history.replaceState(null, "", "#" + id);
    for (const b of $("rows").querySelectorAll("button")) b.setAttribute("aria-pressed", String(Number(b.dataset.id) === id));
    const s = x.summary;
    const verdict = node("div", "rp-verdict " + x.verdict);
    verdict.append(node("b", "", s.headline), s.detail);
    const facts = node("dl");
    for (const [name, value] of [
      ["ผู้โจมตี", x.source_ip],
      ["เครือข่าย", [s.network, s.country].filter(Boolean).join(" · ") || "ไม่ทราบ"],
      ["คำขอทั้งหมด", s.requests.toLocaleString("th-TH")],
      ["เปิดได้ (2xx)", s.opened.toLocaleString("th-TH")],
      ["gateway ปฏิเสธ (403)", s.blocked.toLocaleString("th-TH")],
      ["การป้องกัน", s.actions.join(", ") || "ไม่มีคำสั่งบล็อก"],
    ]) {
      const line = node("div");
      line.append(node("dt", "", name), node("dd", "", value));
      facts.append(line);
    }
    const actions = node("div", "rp-actions");
    actions.append(link("เปิด PDF", id, false), link("ดาวน์โหลด", id, true));
    $("detail").replaceChildren(node("h2", "", s.title), node("p", "when", when(x.started_at)), verdict, facts, actions);
  }

  function draw(total) {
    $("rows").replaceChildren(
      ...items.map((x) => {
        const li = node("li");
        const b = node("button");
        b.type = "button";
        b.dataset.id = x.id;
        b.append(node("b", "", x.summary.title), node("span", "", `${when(x.started_at)} · ${x.source_ip}`));
        if (x.verdict === "check") b.append(node("span", "check", "ต้องตรวจสอบ"));
        b.addEventListener("click", () => {
          pick(x.id);
          if (matchMedia("(max-width: 820px)").matches) $("detail").scrollIntoView({ block: "start" });
        });
        li.append(b);
        return li;
      }),
    );
    $("body").hidden = !items.length;
    if (items.length) {
      say(total > items.length ? `แสดง ${items.length} ฉบับล่าสุด จาก ${total}` : `${total} ฉบับ`);
      pick(items.some((x) => x.id === picked) ? picked : items[0].id);
    }
  }

  async function load() {
    const mine = ++asked;
    const signedIn = window.EdgeAuth.isOperator();
    $("searchBox").hidden = !signedIn;
    if (!signedIn) {
      items = [];
      $("body").hidden = true;
      $("rows").replaceChildren();
      $("detail").replaceChildren();
      return say("ต้องเข้าสู่ระบบก่อนดูรายงาน", true);
    }
    const q = $("search").value.trim();
    try {
      const response = await fetch(`${api}?q=${encodeURIComponent(q)}`);
      if (mine !== asked) return;
      if (response.status === 403) return say("บัญชีนี้ดูรายงานไม่ได้ ต้องเป็น analyst ขึ้นไป");
      if (!response.ok) throw new Error("HTTP " + response.status);
      const data = await response.json();
      if (mine !== asked) return;
      items = data.items;
      draw(data.total);
      if (!items.length)
        say(q ? "ไม่พบรายงานที่ตรงกับคำค้น" : data.enabled ? "ยังไม่มีรายงาน ระบบจะออกให้เองเมื่อมีการโจมตีเว็บจากภายนอก" : "ปิดการออกรายงานอัตโนมัติอยู่");
    } catch {
      if (mine === asked) say("โหลดรายงานไม่ได้ในตอนนี้ ลองเปิดหน้านี้ใหม่อีกครั้ง");
    }
  }

  $("search").addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(load, 300);
  });
  window.addEventListener("hashchange", () => pick(Number(location.hash.slice(1))));
  new MutationObserver(load).observe(document.documentElement, { attributeFilter: ["data-auth"] });
  setInterval(() => document.hidden || load(), 60000);
  load();
})();
