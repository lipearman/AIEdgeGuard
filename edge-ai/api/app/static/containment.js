/* Containment workspace: active gateway throttles (remove) and host isolation
 * requests (two-person rule; the second approval happens in the Approvals tab).
 * The server enforces every rule; this page only shows and asks.
 */
(() => {
  const root = document.getElementById("containmentWorkspace");
  if (!root) return;
  const PREFIX =
    location.pathname.match(/^\/(AIEdgeGuard|aiedge)(?=\/|$)/)?.[0] || "";
  const node = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };
  async function call(path, options = {}) {
    const response = await fetch(PREFIX + path, {
      ...options,
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      signal: AbortSignal.timeout(options.method === "POST" ? 60000 : 15000),
    });
    let data = null;
    try {
      data = await response.json();
    } catch {}
    if (!response.ok) {
      const detail = data && typeof data.detail === "string" ? data.detail : "";
      throw new Error(detail || "HTTP " + response.status);
    }
    return data;
  }
  const duration = (s) =>
    s < 0 ? "ไม่มีกำหนด" : s >= 3600 ? `${Math.round(s / 360) / 10} ชม.` : s >= 60 ? `${Math.round(s / 60)} นาที` : `${s} วินาที`;

  // ---- layout ---------------------------------------------------------------
  const throttles = node("section", "contain-panel");
  const tHead = node("header", "contain-head");
  tHead.append(
    node("h3", "", "Gateway throttles ที่กำลังทำงาน"),
    node("p", "contain-note", "จำกัด rate ต่อ IP ที่ ai-edge-server gateway · หมดอายุเองตาม TTL · ลบก่อนเวลาได้ (บันทึกเป็น decision)"),
  );
  const tBody = node("div", "contain-body");
  throttles.append(tHead, tBody);

  const isolation = node("section", "contain-panel");
  const iHead = node("header", "contain-head");
  iHead.append(
    node("h3", "", "Host isolation (Wazuh agent)"),
    node("p", "contain-note", "ขอแยกเครื่องออกจากเครือข่ายชั่วคราว · ต้องมี 2 คนอนุมัติด้วยบัญชีของตัวเอง · คืนค่าอัตโนมัติเมื่อครบเวลา"),
  );
  const policyBox = node("div", "contain-policy");
  const form = node("form", "contain-form");
  form.id = "isolateForm";
  const agent = node("input");
  Object.assign(agent, { name: "agent_id", required: true, pattern: "[0-9]{3,5}", placeholder: "เช่น 005", inputMode: "numeric", maxLength: 5 });
  const seconds = node("select");
  seconds.name = "duration_seconds";
  const reason = node("input");
  Object.assign(reason, { name: "reason", required: true, minLength: 8, maxLength: 500, placeholder: "เหตุผล (อ้างอิง incident/alert)" });
  const alertId = node("input");
  Object.assign(alertId, { name: "incident_alert_id", maxLength: 200, placeholder: "alert id (ถ้ามี)" });
  const label = (text, input) => {
    const l = node("label", "contain-field", text);
    l.append(input);
    return l;
  };
  const submit = node("button", "workspace-button", "ขออนุมัติ isolation");
  submit.type = "submit";
  submit.dataset.requiresLogin = "";
  const release = node("button", "quiet-button", "Release ทันที");
  release.type = "button";
  release.dataset.requiresLogin = "";
  const formActions = node("div", "contain-actions");
  formActions.append(submit, release);
  form.append(
    label("Agent ID", agent),
    label("ระยะเวลา", seconds),
    label("เหตุผล", reason),
    label("Alert", alertId),
    formActions,
  );
  const result = node("p", "contain-result");
  result.setAttribute("role", "status");
  isolation.append(iHead, policyBox, form, result);
  root.append(throttles, isolation);

  // ---- throttles ------------------------------------------------------------
  async function loadThrottles() {
    let rows;
    try {
      rows = await call("/api/v1/throttles");
    } catch (error) {
      tBody.replaceChildren(node("p", "table-error", "โหลด throttles ไม่ได้: " + error.message));
      return;
    }
    if (!rows.length) {
      tBody.replaceChildren(node("p", "table-empty", "ไม่มี IP ที่ถูกจำกัด rate อยู่ตอนนี้"));
      return;
    }
    const table = node("table", "record-table");
    const head = node("tr");
    for (const h of ["Source IP", "Limit", "หมดอายุใน", "เหตุผล", ""]) {
      const th = node("th", "", h);
      th.scope = "col";
      head.append(th);
    }
    const thead = node("thead");
    thead.append(head);
    const tbody = node("tbody");
    for (const row of rows) {
      const tr = node("tr");
      const cell = (label, text) => {
        const td = node("td", "", text);
        td.dataset.label = label;
        tr.append(td);
        return td;
      };
      cell("Source IP", row.ip);
      cell("Limit", row.rps ? `${row.rps} req/s · burst ${row.burst ?? "—"}` : "—");
      cell("หมดอายุใน", duration(row.expires_in));
      cell("เหตุผล", row.reason || "—");
      const actions = cell("", "");
      const remove = node("button", "reject", "Remove");
      remove.type = "button";
      remove.dataset.requiresLogin = "";
      remove.addEventListener("click", () => removeThrottle(row.ip, remove));
      actions.append(remove);
      tbody.append(tr);
    }
    table.append(thead, tbody);
    tBody.replaceChildren(table);
  }
  async function removeThrottle(ip, button) {
    if (!window.EdgeAuth?.isOperator()) return window.EdgeAuth?.login();
    const why = prompt(`ยกเลิกการจำกัด rate ของ ${ip}? ใส่เหตุผล (บันทึกใน decision):`, "false positive");
    if (why === null) return;
    button.disabled = true;
    try {
      const out = await call(`/api/v1/throttles/${encodeURIComponent(ip)}/remove`, {
        method: "POST",
        body: JSON.stringify({ reason: why.trim().length >= 3 ? why.trim() : "operator removed throttle" }),
      });
      window.EdgeAuth?.notice(`ลบ throttle ${out.ip} แล้ว · decision #${out.decision_id}`);
      await loadThrottles();
    } catch (error) {
      window.alert("ลบไม่ได้: " + error.message);
      button.disabled = false;
    }
  }

  // ---- isolation --------------------------------------------------------------
  let policy = null;
  async function loadPolicy() {
    try {
      policy = await call("/api/v1/containment/policy");
    } catch (error) {
      policyBox.replaceChildren(node("p", "table-error", "โหลด policy ไม่ได้: " + error.message));
      return;
    }
    const items = [
      ["Agents ที่อนุญาต", policy.allowed_agents?.length ? policy.allowed_agents.join(", ") : "ยังไม่มี (ปิดอยู่ · แก้ policy.yaml host_isolation.allowed_agents)"],
      ["ห้าม isolate", (policy.protected_agents || []).join(", ") || "—"],
      ["ต้องอนุมัติ", `${policy.required_approvals} คน (บัญชีต่างกัน)`],
      ["Wazuh API", policy.wazuh_api_configured ? "ตั้งค่าแล้ว" : "ยังไม่ตั้งค่า · คำสั่งจะไม่ถูกส่ง"],
    ];
    const dl = node("dl");
    for (const [k, v] of items) dl.append(node("dt", "", k), node("dd", "", v));
    policyBox.replaceChildren(dl);
    const choices = [300, 900, 1800, 3600, 7200, 14400].filter((s) => s <= policy.max_seconds);
    if (!choices.includes(policy.default_seconds)) choices.push(policy.default_seconds);
    const keep = Number(seconds.value) || policy.default_seconds;
    seconds.replaceChildren(
      ...choices.sort((a, b) => a - b).map((s) => {
        const o = node("option", "", duration(s));
        o.value = String(s);
        o.selected = s === (choices.includes(keep) ? keep : policy.default_seconds);
        return o;
      }),
    );
    const off = !policy.allowed_agents?.length;
    submit.disabled = off;
    submit.title = off ? "ยังไม่มี agent ใน allowlist" : "";
  }
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!window.EdgeAuth?.isOperator()) return window.EdgeAuth?.login();
    const me = window.EdgeAuth.me();
    if (me && !me.named) {
      result.textContent = "การขอ isolation ต้องใช้บัญชีของตัวเอง (Operation Key ใช้ไม่ได้)";
      return;
    }
    if (!confirm(`ขอแยก agent ${agent.value} ออกจากเครือข่าย ${duration(Number(seconds.value))}?\nจะยังไม่ทำอะไรจนกว่าอีกคนจะอนุมัติในแท็บ Approvals`)) return;
    submit.disabled = true;
    result.textContent = "";
    try {
      const out = await call("/api/v1/containment/isolate", {
        method: "POST",
        body: JSON.stringify({
          agent_id: agent.value.trim(),
          duration_seconds: Number(seconds.value),
          reason: reason.value.trim(),
          incident_alert_id: alertId.value.trim(),
        }),
      });
      result.textContent = `สร้างคำขอ decision #${out.decision_id} แล้ว · ${out.approvals}/${out.required} · ให้อีกคนอนุมัติในแท็บ Approvals`;
      form.reset();
      loadPolicy();
    } catch (error) {
      result.textContent = "ขอไม่ได้: " + error.message;
    } finally {
      submit.disabled = !policy?.allowed_agents?.length;
    }
  });
  release.addEventListener("click", async () => {
    if (!window.EdgeAuth?.isOperator()) return window.EdgeAuth?.login();
    const id = agent.value.trim();
    if (!/^\d{3,5}$/.test(id)) {
      result.textContent = "ใส่ Agent ID ก่อน release";
      agent.focus();
      return;
    }
    const why = prompt(`คืนเครือข่ายให้ agent ${id} ทันที? ใส่เหตุผล:`, "incident resolved");
    if (why === null) return;
    release.disabled = true;
    try {
      const out = await call("/api/v1/containment/release", {
        method: "POST",
        body: JSON.stringify({ agent_id: id, reason: why.trim().length >= 3 ? why.trim() : "operator release" }),
      });
      result.textContent = out.result?.ok
        ? `ส่งคำสั่ง release แล้ว · decision #${out.decision_id}`
        : `release ไม่สำเร็จ: ${out.result?.detail || "unknown"} · decision #${out.decision_id}`;
    } catch (error) {
      result.textContent = "release ไม่ได้: " + error.message;
    } finally {
      release.disabled = false;
    }
  });

  window.EdgeContainment = {
    refresh: () => Promise.all([loadThrottles(), loadPolicy()]),
  };
})();
