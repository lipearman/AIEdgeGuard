/* EdgeGuard operator login.
 *
 * Without login every page is read-only: all data stays visible, action
 * controls ask for a login. After login the Operation Key is kept for this
 * browser tab (sessionStorage.opkey) and sent with same-origin API calls.
 *
 * This only mirrors the server: every state-changing endpoint is still gated
 * by require_operation_key, so editing this file cannot unlock anything.
 */
(() => {
  const STORE = "opkey";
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
  const setMode = (next) => {
    mode = next;
    root.dataset.auth = next;
    render();
  };

  // Attach the key to our own API calls; a rejected key ends the session.
  window.fetch = async (input, init = {}) => {
    const key = read();
    let url;
    try {
      url = new URL(input instanceof Request ? input.url : input, location.href);
    } catch {
      return nativeFetch(input, init);
    }
    if (!key || !isApi(url)) return nativeFetch(input, init);
    const headers = new Headers(
      init.headers || (input instanceof Request ? input.headers : undefined),
    );
    if (!headers.has("X-Operation-Key")) headers.set("X-Operation-Key", key);
    const response = await nativeFetch(input, { ...init, headers });
    if (response.status === 403 && gate) {
      const text = await response
        .clone()
        .text()
        .catch(() => "");
      if (/operation key/i.test(text)) {
        write("");
        setMode("readonly");
        notice("Operation Key ถูกปฏิเสธ · กลับเป็นโหมดอ่านอย่างเดียว");
      }
    }
    return response;
  };

  async function verify(key) {
    const response = await nativeFetch(new URL("auth/verify", base), {
      method: "POST",
      headers: key ? { "X-Operation-Key": key } : {},
      signal: AbortSignal.timeout(15000),
    });
    if (response.ok) return (await response.json()).gate !== false;
    if (response.status === 403) return null;
    throw new Error("HTTP " + response.status);
  }

  // ---- header control + dialog -------------------------------------------
  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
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
    "ไม่ login ดูข้อมูลได้อย่างเดียว · ปุ่มคำสั่งจัดการต้อง login",
  );
  const label = el("label", "auth-field", "Operation Key");
  const input = el("input");
  input.type = "password";
  input.name = "operation-key";
  input.autocomplete = "current-password";
  input.required = true;
  input.maxLength = 256;
  label.append(input);
  const error = el("p", "auth-error");
  error.setAttribute("role", "alert");
  const actions = el("div", "auth-actions");
  const cancel = el("button", "quiet-button", "ยกเลิก");
  cancel.type = "button";
  cancel.value = "cancel";
  const submit = el("button", "workspace-button auth-submit", "Login");
  submit.type = "submit";
  actions.append(cancel, submit);
  form.append(title, hint, label, error, actions);
  dialog.append(form);

  function render() {
    const operator = mode === "operator";
    badge.textContent = operator
      ? gate
        ? "OPERATOR"
        : "OPERATOR · NO GATE"
      : "READ-ONLY";
    badge.classList.toggle("operator", operator);
    button.textContent = operator ? "LOGOUT" : "LOGIN";
    button.hidden = operator && !gate;
    button.setAttribute(
      "aria-label",
      operator
        ? "ออกจากระบบผู้ดูแล"
        : "เข้าสู่ระบบเพื่อใช้ปุ่มคำสั่ง",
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
    input.value = "";
    if (!dialog.open) dialog.showModal();
    input.focus();
  }

  cancel.addEventListener("click", () => dialog.close());
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const key = input.value.trim();
    if (!key) return;
    submit.disabled = true;
    error.textContent = "";
    try {
      const ok = await verify(key);
      if (ok === null) {
        error.textContent = "Operation Key ไม่ถูกต้อง";
        input.select();
        return;
      }
      write(key);
      location.reload(); // modules re-initialise with operator controls
    } catch (exc) {
      error.textContent = "ตรวจสอบไม่สำเร็จ: " + exc.message;
    } finally {
      submit.disabled = false;
    }
  });
  button.addEventListener("click", () => {
    if (mode === "operator") {
      write("");
      location.reload();
    } else open();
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

  // Confirm the stored key (or learn that the server has no gate at all).
  verify(read())
    .then((result) => {
      if (result === null) {
        if (read()) notice("Session หมดอายุหรือ key ถูกเปลี่ยน · โหมดอ่านอย่างเดียว");
        write("");
        setMode("readonly");
      } else {
        gate = result;
        setMode("operator");
      }
    })
    .catch(() => render());

  window.EdgeAuth = {
    isOperator: () => mode === "operator",
    login: open,
  };
})();
