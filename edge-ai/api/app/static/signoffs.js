/* Independent evidence sign-off (maker/checker) for a pinned case check.
 * Two different named accounts (password + TOTP); the break-glass key and
 * self-reported labels never count. "Independently verified" also needs a
 * fully consistent check and evidence from two sensor families. The server
 * computes every outcome; this file only shows it.
 */
(() => {
  const prefix =
    location.pathname.match(/^\/(AIEdgeGuard|aiedge)(?=\/|$)/)?.[0] || "";
  const n = (tag, text, cls) => {
    const e = document.createElement(tag);
    if (text !== undefined) e.textContent = String(text);
    if (cls) e.className = cls;
    return e;
  };
  const OUTCOME = {
    awaiting_checker: "รอผู้ตรวจคนที่สอง",
    disputed: "ผู้ตรวจไม่เห็นด้วย",
    independently_verified: "ยืนยันโดยอิสระ (2 คน · 2 แหล่งเซนเซอร์)",
    confirmed_limited: "ยืนยันแบบจำกัด (แหล่งเดียว หรือ check ไม่สอดคล้องทั้งหมด)",
  };
  async function api(path, options = {}) {
    const response = await fetch(prefix + "/api/v1/evidence-signoffs" + path, {
      ...options,
      headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(20000),
    });
    let data = null;
    try {
      data = await response.json();
    } catch {}
    if (!response.ok)
      throw new Error(
        data && typeof data.detail === "string" ? data.detail : "HTTP " + response.status,
      );
    return data;
  }

  function attach(parent, caseId) {
    const box = n("section", undefined, "case-check-review signoff");
    box.append(
      n("h4", "Independent sign-off (maker / checker)"),
      n(
        "p",
        "ต้องใช้บัญชีของตัวเอง 2 คน (คนเซ็นกับคนตรวจห้ามเป็นคนเดียวกัน) · Operation Key เซ็นไม่ได้ · ไม่ได้ยืนยัน causal chain หรือความแท้ของเซนเซอร์",
        "case-help",
      ),
    );
    const list = n("div", undefined, "signoff-list");
    const form = n("form", undefined, "signoff-form");
    const why = n("textarea");
    Object.assign(why, { name: "rationale", required: true, minLength: 12, maxLength: 2000, rows: 3 });
    const label = n("label", "เหตุผลของผู้เซ็น (maker)");
    label.append(why);
    const sign = n("button", "Sign this pinned check", "workspace-button");
    form.append(label, sign);
    const status = n("p", "เลือก check ที่บันทึกแล้วก่อน", "check-status");
    status.setAttribute("role", "status");
    box.append(list, form, status);
    parent.append(box);
    let checkId = null;

    const me = () => window.EdgeAuth?.me?.();
    function row(s) {
      const d = n("div", undefined, "signoff-item");
      d.dataset.outcome = s.outcome;
      d.append(
        n("strong", OUTCOME[s.outcome] || s.outcome),
        n(
          "p",
          `Maker: ${s.maker_username} · ${s.maker_rationale} · families: ${(s.families || []).join(", ") || "—"} · check: ${s.check_state}`,
          "case-help",
        ),
      );
      if (s.verdict)
        d.append(n("p", `Checker: ${s.checker_username} · ${s.verdict} · ${s.checker_rationale}`, "case-help"));
      else if (s.check_id === checkId) {
        const f = n("form", undefined, "signoff-form");
        const text = n("textarea");
        Object.assign(text, { required: true, minLength: 12, maxLength: 2000, rows: 2, placeholder: "เหตุผลของผู้ตรวจ (checker)" });
        const ok = n("button", "Confirm", "workspace-button");
        ok.value = "confirmed";
        const no = n("button", "Dispute", "quiet-button");
        no.value = "disputed";
        f.append(text, ok, no);
        f.addEventListener("submit", async (event) => {
          event.preventDefault();
          const verdict = event.submitter?.value || "confirmed";
          if (me() && me().username === s.maker_username) {
            status.textContent = "ผู้ตรวจต้องเป็นคนละคนกับผู้เซ็น · ให้อีกคน login ด้วยบัญชีของตัวเอง";
            return;
          }
          ok.disabled = no.disabled = true;
          try {
            await api(`/${s.id}/check`, {
              method: "POST",
              body: JSON.stringify({ verdict, rationale: text.value.trim() }),
            });
            status.textContent = "บันทึกผลผู้ตรวจแล้ว";
            await refresh(checkId);
          } catch (e) {
            status.textContent = e.message;
            ok.disabled = no.disabled = false;
          }
        });
        d.append(f);
      }
      return d;
    }
    async function refresh(id) {
      checkId = id || null;
      sign.disabled = !checkId;
      try {
        const rows = await api("?case_id=" + encodeURIComponent(caseId));
        list.replaceChildren(...(rows.length ? rows.map(row) : [n("p", "ยังไม่มี sign-off", "case-help")]));
      } catch (e) {
        list.replaceChildren(n("p", "โหลด sign-off ไม่ได้: " + e.message, "case-help"));
      }
    }
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!checkId) return;
      const who = me();
      if (who && !who.named) {
        status.textContent = "ต้องใช้บัญชีของตัวเอง (Operation Key เซ็นไม่ได้)";
        return;
      }
      sign.disabled = true;
      try {
        await api("", {
          method: "POST",
          body: JSON.stringify({ case_id: caseId, check_id: checkId, rationale: why.value.trim() }),
        });
        why.value = "";
        status.textContent = "เซ็นแล้ว · รอผู้ตรวจคนที่สอง";
        await refresh(checkId);
      } catch (e) {
        status.textContent = e.message;
        sign.disabled = false;
      }
    });
    refresh(null);
    return { refresh };
  }

  window.EdgeSignoffs = { attach };
})();
