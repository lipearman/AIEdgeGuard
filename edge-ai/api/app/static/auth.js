/* EdgeGuard operator login.
 *
 * Named accounts: username + password + 6-digit authenticator code. The
 * server sets an HttpOnly session cookie; this file never sees the token.
 * Break-glass: the shared Operation Key still works (admin role, audited on
 * every write) but it is not a person, so it cannot be a second approver or
 * sign evidence.
 *
 * Without login every page is read-only. Older page modules read
 * sessionStorage.opkey and send it as X-Operation-Key; after a named login
 * that slot holds the SESSION sentinel and the fetch wrapper below swaps it
 * for the CSRF header, so the cookie does the authenticating.
 *
 * This only mirrors the server: every state-changing endpoint is gated by
 * identity.require(role), so editing this file cannot unlock anything.
 */
(() => {
  const STORE = "opkey";
  const SESSION = "@session";
  const CSRF = "X-EdgeGuard-Request";
  // Controls that change state, spend GPU time or call external sources.
  const ACTIONS = [
    "[data-requires-login]",
    ".row-actions button", // approve / reject pending decisions
    "#runLab",
    "#attack",
    "#assetSave",
    "#assetAssess",
    "#epssFetch",
    "#intelSync",
    "#sourceNvdFetch",
    ".source-refresh",
    "#evalCreateSave",
    "#evalLabelSave",
    "#evalRun",
    "#triageBypass",
    "#assetForm button:not([type=button])",
    "#sourceAssessmentForm button:not([type=button])",
    ".review-form button:not([type=button])",
    ".case-create button:not([type=button])",
    ".check-create button:not([type=button])",
    ".check-review-form button:not([type=button])",
    ".signoff-form button:not([type=button])",
  ].join(",");
  const WRITE_FORMS = [
    "#assetForm",
    "#sourceAssessmentForm",
    "#evalCreateForm",
    "#evalLabelForm",
    ".review-form",
    ".case-create form",
    ".check-create form",
    ".check-review-form",
    ".signoff-form",
    "#isolateForm",
  ].join(",");

  const root = document.documentElement;
  const base = new URL("api/v1/", location.href.replace(/[?#].*$/, ""));
  const nativeFetch = window.fetch.bind(window);
  const read = () => {
    try {
      return sessionStorage.getItem(STORE) || "";
    } catch {
      return "";
    }
  };
  const write = (value) => {
    try {
      if (value) sessionStorage.setItem(STORE, value);
      else sessionStorage.removeItem(STORE);
    } catch {}
  };
  const isApi = (url) =>
    url.origin === location.origin && url.pathname.includes("/api/v1/");

  let mode = read() ? "operator" : "readonly";
  let gate = true;
  let me = null; // {username, role, method, named}
  const setMode = (next) => {
    mode = next;
    root.dataset.auth = next;
    if (me) root.dataset.role = me.role;
    else delete root.dataset.role;
    render();
  };

  // Same-origin API calls: session -> CSRF header; break-glass -> key header.
  window.fetch = async (input, init = {}) => {
    let url;
    try {
      url = new URL(input instanceof Request ? input.url : input, location.href);
    } catch {
      return nativeFetch(input, init);
    }
    if (!isApi(url)) return nativeFetch(input, init);
    const headers = new Headers(
      init.headers || (input instanceof Request ? input.headers : undefined),
    );
    const stored = read();
    const sent = headers.get("X-Operation-Key");
    if (sent === SESSION || (!sent && stored === SESSION))
      headers.delete("X-Operation-Key");
    else if (!sent && stored) headers.set("X-Operation-Key", stored);
    headers.set(CSRF, "1");
    const response = await nativeFetch(input, {
      ...init,
      headers,
      credentials: "same-origin",
    });
    if (response.status === 403 && gate && mode === "operator") {
      const text = await response
        .clone()
        .text()
        .catch(() => "");
      if (/login required/i.test(text)) {
        write("");
        me = null;
        setMode("readonly");
        notice("Session หมดอายุ · กลับเป็นโหมดอ่านอย่างเดียว");
      } else if (/role '/i.test(text)) {
        notice("สิทธิ์ " + (me?.role || "") + " ทำคำสั่งนี้ไม่ได้");
        // Older modules drop sessionStorage.opkey on any 403; a role refusal
        // does not end the session, so put the sentinel back after they run.
        if (me?.method === "session")
          setTimeout(() => read() || write(SESSION), 0);
      }
    }
    return response;
  };

  async function fetchMe(key) {
    const headers = key && key !== SESSION ? { "X-Operation-Key": key } : {};
    const response = await nativeFetch(new URL("auth/me", base), {
      headers,
      credentials: "same-origin",
      signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) throw new Error("HTTP " + response.status);
    return response.json();
  }

  // ---- header control + dialog -------------------------------------------
  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const field = (labelText, attrs) => {
    const label = el("label", "auth-field", labelText);
    const input = el("input");
    Object.assign(input, attrs);
    label.append(input);
    return [label, input];
  };
  const badge = el("span", "auth-badge");
  const button = el("button", "quiet-button auth-button");
  button.type = "button";
  const toast = el("p", "auth-toast");
  toast.setAttribute("role", "status");

  const dialog = el("dialog", "auth-dialog");
  dialog.setAttribute("aria-labelledby", "authTitle");
  const form = el("form");
  form.method = "dialog";
  const title = el("h2", "", "เข้าสู่ระบบผู้ดูแล");
  title.id = "authTitle";
  const hint = el(
    "p",
    "auth-hint",
    "ไม่ login ดูข้อมูลได้อย่างเดียว · ปุ่มคำสั่งต้อง login ด้วยบัญชีของตัวเอง + รหัส 6 หลักจากแอป Authenticator",
  );
  const named = el("div", "auth-named");
  const [userLabel, userInput] = field("ชื่อผู้ใช้", {
    type: "text",
    name: "username",
    autocomplete: "username",
    maxLength: 40,
    spellcheck: false,
  });
  const [passLabel, passInput] = field("รหัสผ่าน", {
    type: "password",
    name: "password",
    autocomplete: "current-password",
    maxLength: 256,
  });
  const [codeLabel, codeInput] = field("รหัส 6 หลัก (Authenticator)", {
    type: "text",
    name: "totp",
    autocomplete: "one-time-code",
    inputMode: "numeric",
    pattern: "[0-9]{6}",
    maxLength: 6,
  });
  named.append(userLabel, passLabel, codeLabel);
  const glass = el("details", "auth-glass");
  const glassSummary = el("summary", "", "Break-glass: Operation Key");
  const glassNote = el(
    "p",
    "auth-hint",
    "ใช้เมื่อบัญชีใช้ไม่ได้เท่านั้น · ทุกคำสั่งถูกบันทึก · อนุมัติคนที่สองและ sign-off หลักฐานไม่ได้",
  );
  const [keyLabel, keyInput] = field("Operation Key", {
    type: "password",
    name: "operation-key",
    autocomplete: "off",
    maxLength: 256,
  });
  glass.append(glassSummary, glassNote, keyLabel);
  const error = el("p", "auth-error");
  error.setAttribute("role", "alert");
  const actions = el("div", "auth-actions");
  const cancel = el("button", "quiet-button", "ยกเลิก");
  cancel.type = "button";
  const submit = el("button", "workspace-button auth-submit", "Login");
  submit.type = "submit";
  actions.append(cancel, submit);
  form.append(title, hint, named, glass, error, actions);
  dialog.append(form);

  const ROLE_TH = {
    viewer: "ดูอย่างเดียว",
    analyst: "analyst",
    responder: "responder",
    admin: "admin",
  };
  function render() {
    const operator = mode === "operator";
    let text = "READ-ONLY";
    if (operator && !gate) text = "OPERATOR · NO GATE";
    else if (operator && me?.method === "break_glass") text = "BREAK-GLASS · ADMIN";
    else if (operator && me) text = `${me.username} · ${me.role.toUpperCase()}`;
    else if (operator) text = "OPERATOR";
    badge.textContent = text;
    badge.title = me ? ROLE_TH[me.role] || me.role : "";
    badge.classList.toggle("operator", operator);
    badge.classList.toggle("break-glass", me?.method === "break_glass");
    button.textContent = operator ? "LOGOUT" : "LOGIN";
    button.hidden = operator && !gate;
    button.setAttribute(
      "aria-label",
      operator ? "ออกจากระบบผู้ดูแล" : "เข้าสู่ระบบเพื่อใช้ปุ่มคำสั่ง",
    );
  }
  let toastTimer;
  function notice(message) {
    toast.textContent = message;
    toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("show"), 4500);
  }
  function open() {
    error.textContent = "";
    passInput.value = "";
    codeInput.value = "";
    keyInput.value = "";
    if (!dialog.open) dialog.showModal();
    (userInput.value ? passInput : userInput).focus();
  }

  async function detail(response) {
    try {
      const body = await response.json();
      return typeof body.detail === "string" ? body.detail : "HTTP " + response.status;
    } catch {
      return "HTTP " + response.status;
    }
  }

  cancel.addEventListener("click", () => dialog.close());
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    submit.disabled = true;
    error.textContent = "";
    try {
      const key = keyInput.value.trim();
      if (glass.open && key) {
        const result = await fetchMe(key);
        if (!result.authenticated || result.method !== "break_glass") {
          error.textContent = "Operation Key ไม่ถูกต้อง";
          keyInput.select();
          return;
        }
        write(key);
        location.reload();
        return;
      }
      const username = userInput.value.trim();
      const password = passInput.value;
      const code = codeInput.value.trim();
      if (!username || !password || !/^\d{6}$/.test(code)) {
        error.textContent = "กรอกชื่อผู้ใช้ รหัสผ่าน และรหัส 6 หลัก";
        return;
      }
      const response = await nativeFetch(new URL("auth/login", base), {
        method: "POST",
        headers: { "Content-Type": "application/json", [CSRF]: "1" },
        credentials: "same-origin",
        body: JSON.stringify({ username, password, code }),
        signal: AbortSignal.timeout(20000),
      });
      if (!response.ok) {
        error.textContent =
          response.status === 429
            ? "ล็อกชั่วคราวเพราะใส่ผิดหลายครั้ง · ลองใหม่ภายหลัง"
            : response.status === 403
              ? "ชื่อผู้ใช้ รหัสผ่าน หรือรหัส 6 หลักไม่ถูกต้อง"
              : await detail(response);
        codeInput.value = "";
        passInput.select();
        return;
      }
      write(SESSION);
      location.reload(); // modules re-initialise with operator controls
    } catch (exc) {
      error.textContent = "ตรวจสอบไม่สำเร็จ: " + exc.message;
    } finally {
      submit.disabled = false;
    }
  });
  button.addEventListener("click", async () => {
    if (mode !== "operator") return open();
    if (me?.method === "session") {
      await nativeFetch(new URL("auth/logout", base), {
        method: "POST",
        headers: { [CSRF]: "1" },
        credentials: "same-origin",
      }).catch(() => {});
    }
    write("");
    location.reload();
  });

  // ---- read-only enforcement in the UI -----------------------------------
  const locked = (target) =>
    mode === "readonly" && target instanceof Element && target.closest(ACTIONS);
  document.addEventListener(
    "click",
    (event) => {
      if (!locked(event.target)) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      open();
    },
    true,
  );
  document.addEventListener(
    "submit",
    (event) => {
      if (mode !== "readonly" || !event.target.matches?.(WRITE_FORMS)) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      open();
    },
    true,
  );

  function mount() {
    const tools = document.querySelector(".header-tools");
    const wrap = el("span", "auth-control");
    wrap.append(badge, button);
    if (tools) tools.prepend(wrap);
    else document.body.prepend(wrap);
    document.body.append(dialog, toast);
    render();
  }

  root.dataset.auth = mode;
  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", mount, { once: true });
  else mount();

  // Who am I? A session cookie wins over a stored key (same order as the server).
  const ready = fetchMe(read())
    .then((result) => {
      gate = result.gate !== false;
      if (!result.authenticated) {
        if (read()) notice("Session หมดอายุหรือ key ถูกเปลี่ยน · โหมดอ่านอย่างเดียว");
        write("");
        me = null;
        setMode("readonly");
        return null;
      }
      me = {
        username: result.username,
        role: result.role,
        method: result.method,
        named: !!result.named,
      };
      if (result.method === "session") write(SESSION);
      else if (result.method === "ungated" && !read()) write(SESSION);
      setMode("operator");
      return me;
    })
    .catch(() => {
      render();
      return null;
    });

  window.EdgeAuth = {
    isOperator: () => mode === "operator",
    login: open,
    me: () => me,
    ready: () => ready,
    canAct: (role) => {
      const order = ["viewer", "analyst", "responder", "admin"];
      return mode === "operator" && (!me || order.indexOf(me.role) >= order.indexOf(role));
    },
    notice,
  };
})();
