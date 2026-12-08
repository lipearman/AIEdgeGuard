"use strict";

const byId = (id) => document.getElementById(id);
const api = new URL("api/v1/project-comparison/", location.href);
const projectSelect = byId("projects");
const runSelect = byId("runs");
const statusLine = byId("status");
const dialog = byId("importDialog");
const form = byId("importForm");
const time = new Intl.DateTimeFormat("en-GB", { timeStyle: "medium", timeZone: "UTC" });
const projects = new Map();
let page = 1;
let hasNext = false;
let busy = false;
let navigation = 0;
let evidenceTimer;
let activeReport;
let displayedReview;
let historyCursor;
let historyRequest = 0;
let baselineRequest = 0;
let baselineCursor;
const baselines = new Map();

async function request(path, body, timeout = 20000) {
  const response = await fetch(new URL(path, api), {
    cache: "no-store",
    signal: AbortSignal.timeout(timeout),
    ...(body && { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }),
  });
  const data = await response.json();
  if (!response.ok) {
    if (response.status === 422 && Array.isArray(data.detail)) {
      throw new Error("ข้อมูลที่กรอกไม่ตรงตามรูปแบบ โปรดตรวจเวอร์ชัน รหัสอ้างอิง และตัวเลข");
    }
    throw new Error(typeof data.detail === "string" ? data.detail : `HTTP ${response.status}`);
  }
  return data;
}

function syncControls() {
  const canAct = window.EdgeAuth.canAct("analyst");
  projectSelect.disabled = busy || !projects.size;
  runSelect.disabled = busy || !runSelect.value;
  byId("previous").disabled = busy || page === 1;
  byId("next").disabled = busy || !hasNext;
  byId("run").disabled = busy || !projectSelect.value || !canAct;
  byId("openImport").disabled = byId("run").disabled;
  byId("review").disabled = busy || !activeReport || !canAct;
  byId("history").disabled = busy || !activeReport?.latest_review;
  byId("compareBaseline").disabled = busy || !activeReport;
  form.querySelector("button[type=submit]").disabled = busy;
}

function showRoute(id, result, kind) {
  const card = byId(id);
  const put = (field, value) => { card.querySelector(`[data-field="${field}"]`).textContent = value; };
  card.querySelector(".source").textContent = result ? kind === "probe" ? "ตรวจ HTTP" : "รายงานนำเข้า" : "";
  put("status", result?.status ?? "—");
  put("latency", result?.latency_ms == null ? "—" : `${result.latency_ms} ms`);
  const outcome = {
    response: "ได้รับ HTTP response",
    timeout: "หมดเวลารอ",
    unreachable: "เชื่อมต่อไม่ได้",
  };
  put("outcome", result ? outcome[result.outcome] ?? "ผลที่นำเข้า" : "—");
  put("reference", result?.reference ?? "");
}

function render(report) {
  if (activeReport?.id !== report?.id) {
    resetBaselines();
    displayedReview = undefined;
    byId("reviewResult").textContent = "";
    byId("modelReview").hidden = true;
  }
  activeReport = report;
  if (report?.latest_review && !displayedReview) displayReview(report.latest_review);
  byId("case").textContent = report?.case ?? "ยังไม่ได้เลือกรอบ";
  byId("date").textContent = report ? `· ${report.project.version} · ${new Date(report.created_at).toLocaleString()}` : "";
  let verdict = "ยังไม่มีผลเทียบ";
  if (report?.direct && report?.protected) {
    const confirmed = report.evidence?.some((entry) => entry.source === "CrowdSec"
      && entry.outcome === "waf_block" && entry.route === "protected" && entry.match === "request_id");
    verdict = report.protected.status === 403 ? confirmed ? "CrowdSec ยืนยันการบล็อก" : "ยังยืนยันการบล็อกไม่ได้"
      : report.direct.status == null || report.protected.status == null ? "มีผลที่ต้องตรวจสอบ"
        : "บันทึกผลสองเส้นทางแล้ว";
  }
  byId("verdict").textContent = verdict;
  for (const route of ["direct", "protected"]) showRoute(route, report?.[route], report?.kind);
  const rows = report?.evidence ?? [];
  byId("evidence").replaceChildren(...rows.map((entry) => {
    const row = document.createElement("tr");
    const origin = entry.origin_status && entry.origin_status !== "0" ? ` · upstream ${entry.origin_status}` : "";
    const results = {
      waf_block: "AppSec บันทึกการบล็อก", waf_alert: "AppSec alert",
      ids: "Network alert", edr: "Host alert",
    };
    const route = { direct: "Direct", protected: "Protected", undetermined: "ยังระบุเส้นทางไม่ได้" };
    const outcomeText = entry.source === "Traefik" ? `HTTP ${entry.status}${origin}` : results[entry.outcome];
    const match = entry.match === "candidate" ? " · อาจเกี่ยวข้อง" : " · ตรงรหัสคำขอ";
    for (const value of [time.format(new Date(entry.observed_at)), route[entry.route], entry.source,
      `${outcomeText} · #${entry.id}${match}`]) {
      row.insertCell().textContent = value;
    }
    return row;
  }));
  byId("evidenceStatus").textContent = report?.sensor_window_limited ? "เหตุการณ์เกินขีดจำกัดของช่วงเวลา จึงยังไม่ได้จับคู่หลักฐานเซ็นเซอร์"
    : rows.length ? "เหตุการณ์ที่อาจเกี่ยวข้องต้องตรวจหลักฐานเพิ่มเติมก่อนสรุป"
    : report?.kind === "probe"
    ? "ยังไม่พบ access log ของ Traefik ที่ตรงกับรหัสคำขอ"
    : report ? "ดูเลขอ้างอิงจากรายงานนำเข้าในการ์ดแต่ละฝั่ง" : "ยังไม่มีหลักฐานสำหรับรอบนี้";
  syncControls();
}

function resetBaselines() {
  ++baselineRequest;
  baselineCursor = undefined;
  baselines.clear();
  byId("baselineRun").replaceChildren(new Option("เลือกรอบก่อนหน้า", ""));
  for (const id of ["baselineRun", "baselineLabel", "olderBaselines", "baselineResults"]) byId(id).hidden = true;
  byId("baselineStatus").textContent = "";
}

async function loadBaselines(older = false) {
  if (!older) resetBaselines();
  const token = ++baselineRequest;
  const runId = activeReport.id;
  const state = byId("baselineStatus");
  const more = byId("olderBaselines");
  const select = byId("baselineRun");
  more.disabled = true;
  state.textContent = "กำลังโหลดรอบก่อนหน้า…";
  try {
    const cursor = older && baselineCursor ? `?before=${encodeURIComponent(baselineCursor)}` : "";
    const response = await request(`runs/${runId}/baselines${cursor}`);
    if (token !== baselineRequest) return;
    for (const row of response.runs) {
      baselines.set(row.id, row);
      select.append(new Option(`${row.version} · ${new Date(row.created_at).toLocaleString()}`, row.id));
    }
    baselineCursor = response.next_before;
    more.hidden = !baselineCursor;
    select.hidden = byId("baselineLabel").hidden = baselines.size === 0;
    state.textContent = baselines.size ? "" : "ยังไม่มีรอบก่อนหน้าของโปรเจกต์ สภาพแวดล้อม และกรณีเดียวกัน";
  } catch (error) {
    if (token === baselineRequest) state.textContent = error.message;
  } finally {
    if (token === baselineRequest) more.disabled = false;
  }
}

byId("compareBaseline").addEventListener("click", () => loadBaselines());
byId("olderBaselines").addEventListener("click", () => loadBaselines(true));
byId("baselineRun").addEventListener("change", (event) => {
  const baseline = baselines.get(event.target.value);
  byId("baselineResults").hidden = !baseline;
  if (!baseline) return;
  const describe = (result) => {
    if (!result) return "ขาดผล";
    const outcome = result.status ? `HTTP ${result.status}` :
      ({ timeout: "หมดเวลารอ", unreachable: "เชื่อมต่อไม่ได้" }[result.outcome] ?? "ไม่ระบุ HTTP");
    return result.latency_ms == null ? outcome : `${outcome} · ${result.latency_ms} ms`;
  };
  const rows = ["direct", "protected"].map((route) => {
    const row = document.createElement("tr");
    const old = baseline[route];
    const latest = activeReport[route];
    const delta = Number.isFinite(old?.latency_ms) && Number.isFinite(latest?.latency_ms) && old.status && latest.status
      ? latest.latency_ms - old.latency_ms : null;
    for (const value of [route === "direct" ? "Direct" : "Protected", describe(old), describe(latest),
      delta === null ? "—" : `${delta > 0 ? "+" : ""}${delta.toFixed(1)} ms`]) row.insertCell().textContent = value;
    return row;
  });
  byId("baselineRows").replaceChildren(...rows);
  byId("baselineStatus").textContent = "ผลต่างนี้เทียบจากสองรอบที่เลือก ข้อสรุปการแก้ไขต้องตรวจหลักฐานประกอบ";
});

function projectContext() {
  const project = projects.get(projectSelect.value);
  byId("environment").textContent = project?.environment ?? "—";
  byId("version").textContent = project?.version ?? "—";
}

async function loadDetails(id) {
  clearTimeout(evidenceTimer);
  if (!id) return render(null);
  const revision = ++navigation;
  const deadline = Date.now() + 26000;
  async function update() {
    try {
      const report = await request(`runs/${id}`);
      if (revision !== navigation) return;
      render(report);
      if (report.kind === "probe" && Date.now() < deadline
          && Date.now() - Date.parse(report.created_at) < 90000) {
        evidenceTimer = setTimeout(update, 3000);
      }
    } catch (error) {
      if (revision === navigation) statusLine.textContent = error.message;
    }
  }
  await update();
}

async function loadHistory(selectedRun) {
  const result = await request(`runs?project_id=${encodeURIComponent(projectSelect.value)}&page=${page}`);
  hasNext = result.has_next;
  runSelect.replaceChildren(...result.runs.map((run) => new Option(
    `${new Date(run.created_at).toLocaleString()} · ${run.version} · ${run.kind === "probe" ? "HTTP" : "นำเข้า"}`, run.id,
  )));
  if (selectedRun && result.runs.some((run) => run.id === selectedRun)) runSelect.value = selectedRun;
  if (!result.runs.length) runSelect.append(new Option("ยังไม่มีรอบ", ""));
  await loadDetails(runSelect.value);
}

async function perform(work, errorNode = statusLine) {
  if (busy) return;
  ++navigation;
  clearTimeout(evidenceTimer);
  busy = true;
  errorNode.textContent = "";
  syncControls();
  try {
    await work();
  } catch (error) {
    errorNode.textContent = error.message;
  } finally {
    busy = false;
    syncControls();
  }
}

projectSelect.addEventListener("change", () => perform(async () => {
  page = 1;
  projectContext();
  render(null);
  await loadHistory();
}));
runSelect.addEventListener("change", () => loadDetails(runSelect.value));
for (const [button, delta] of [["previous", -1], ["next", 1]]) {
  byId(button).addEventListener("click", () => perform(async () => {
    page += delta;
    try {
      await loadHistory();
    } catch (error) {
      page -= delta;
      throw error;
    }
  }));
}
byId("run").addEventListener("click", () => perform(async () => {
  statusLine.textContent = "กำลังตรวจ HTTP ปกติทั้งสองเส้นทาง…";
  const result = await request("runs", { project_id: projectSelect.value });
  statusLine.textContent = "บันทึกผลแล้ว";
  page = 1;
  await loadHistory(result.id);
}));
byId("review").addEventListener("click", () => {
  const selected = activeReport.id;
  const output = byId("reviewResult");
  perform(async () => {
    output.textContent = "กำลังตรวจหลักฐานและรอโมเดลจาก llm-server…";
    const verdict = await request(`runs/${selected}/review`, {}, 105000);
    if (verdict.review_id) {
      activeReport.latest_review = verdict;
      displayReview(verdict);
      return;
    }
    const unavailable = {
      insufficient_evidence: "หลักฐานยังไม่เพียงพอสำหรับส่งให้โมเดล",
      busy: "โมเดลกำลังประเมินรอบอื่น ลองใหม่เมื่อรอบนั้นเสร็จ",
      unavailable: "ยังรับผลวิเคราะห์จาก llm-server ไม่ได้",
    };
    output.textContent = unavailable[verdict.llm?.status] ?? "ยังไม่มีผลวิเคราะห์ใหม่";
  }, output);
});

function displayReview(verdict) {
  displayedReview = verdict.review_id;
  const review = verdict.llm;
  byId("reviewResult").textContent = `${verdict.engine} · หลักฐานตรงรหัส ${verdict.correlated.length} รายการ · อาจเกี่ยวข้อง ${verdict.candidates.length} รายการ`;
  byId("modelReview").hidden = false;
  byId("reviewSaved").textContent = `ผล #${verdict.review_id} · ${new Date(verdict.saved_at).toLocaleString()}`;
  byId("reviewModel").textContent = review.model;
  byId("reviewSummary").textContent = review.summary;
  byId("reviewLimits").textContent = [
    review.limitations,
    review.citations_incomplete ? "โมเดลส่งรหัสอ้างอิงไม่ครบหรือไม่ตรงกับหลักฐาน" : "",
  ].filter(Boolean).join(" · ");
  const citations = byId("reviewCitations");
  citations.replaceChildren();
  for (const key of review.evidence_ids) {
    const event = verdict.evidence_snapshot.find((entry) => entry.key === key);
    if (!event) continue;
    const detail = document.createElement("span");
    const route = { direct: "Direct", protected: "Protected", undetermined: "ยังระบุเส้นทางไม่ได้" };
    const status = event.status == null ? event.outcome : `HTTP ${event.status}`;
    detail.textContent = `${key} · ${route[event.route]} · ${status} · ${time.format(new Date(event.observed_at))} UTC`;
    citations.append(detail, document.createElement("br"));
  }
}

const reviewHistory = byId("reviewHistory");
async function loadReviews(before) {
  const button = byId("olderReviews");
  const state = byId("historyStatus");
  const token = ++historyRequest;
  button.disabled = true;
  state.textContent = "กำลังโหลดประวัติ…";
  try {
    const suffix = before ? `?before=${before}` : "";
    const data = await request(`runs/${activeReport.id}/reviews${suffix}`);
    if (token !== historyRequest || !reviewHistory.open) return;
    for (const review of data.reviews) {
      const item = document.createElement("li");
      const open = document.createElement("button");
      open.type = "button";
      open.textContent = `#${review.review_id} · ${new Date(review.saved_at).toLocaleString()}`;
      open.onclick = () => {
        displayReview(review);
        reviewHistory.close();
      };
      item.append(open);
      byId("reviewList").append(item);
    }
    historyCursor = data.next_before;
    button.hidden = !historyCursor;
    state.textContent = data.reviews.length ? "" : "ยังไม่มีผลวิเคราะห์ที่บันทึกไว้";
  } catch (error) {
    if (token === historyRequest) state.textContent = error.message;
  } finally {
    if (token === historyRequest) button.disabled = false;
  }
}
byId("history").addEventListener("click", () => {
  byId("reviewList").replaceChildren();
  byId("olderReviews").hidden = true;
  reviewHistory.showModal();
  loadReviews();
});
byId("olderReviews").addEventListener("click", () => loadReviews(historyCursor));
byId("closeHistory").addEventListener("click", () => reviewHistory.close());
byId("openImport").addEventListener("click", () => {
  form.reset();
  byId("fileStatus").textContent = "";
  byId("importError").textContent = "";
  const project = projects.get(projectSelect.value);
  byId("importProject").textContent = `${project.name} · ${project.environment}`;
  form.elements.version.value = project.version;
  dialog.showModal();
});
byId("reportFile").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  const status = byId("fileStatus");
  try {
    if (file.size > 32768) throw new Error("ไฟล์ JSON ต้องมีขนาดไม่เกิน 32 KB");
    const data = JSON.parse(await file.text());
    if (event.target.files[0] !== file || !dialog.open) return;
    if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("ไฟล์ต้องเป็น JSON object");
    const project = projects.get(projectSelect.value);
    if (data.project_id !== project.id || data.version !== project.version) {
      throw new Error("โปรเจกต์หรือเวอร์ชันในไฟล์ไม่ตรงกับรายการที่เลือก");
    }
    const short = (value) => typeof value === "string" && value.trim().length > 0 && value.trim().length <= 120;
    if (!short(data.case) || !data.direct) throw new Error("ไฟล์ต้องมีรหัสกรณีและผล Direct");
    for (const entry of [data.direct, data.protected].filter(Boolean)) {
      if (!short(entry.reference) || (entry.status != null && (!Number.isInteger(entry.status) ||
          entry.status < 100 || entry.status > 599)) || (entry.latency_ms != null &&
          (!Number.isFinite(entry.latency_ms) || entry.latency_ms < 0 || entry.latency_ms > 300000))) {
        throw new Error("ตรวจเลขอ้างอิง HTTP status และ latency ในไฟล์");
      }
    }
    form.elements.case.value = data.case;
    for (const route of ["direct", "protected"]) {
      for (const [field, key] of [["reference", "reference"], ["status", "status"], ["latency", "latency_ms"]]) {
        form.elements[`${route}_${field}`].value = data[route]?.[key] ?? "";
      }
    }
    status.textContent = "อ่านไฟล์แล้ว ตรวจข้อมูลก่อนกดบันทึกผล";
  } catch (error) {
    status.textContent = error instanceof SyntaxError ? "อ่านไฟล์ JSON ไม่ได้" : error.message;
  }
});
byId("downloadReportTemplate").addEventListener("click", () => {
  const project = projects.get(projectSelect.value);
  const report = {
    project_id: project.id, version: project.version, case: "",
    direct: { reference: "", status: null, latency_ms: null },
    protected: null,
  };
  const link = document.createElement("a");
  link.download = `${project.id}-report-template.json`;
  link.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
});
byId("closeImport").addEventListener("click", () => dialog.close());
form.addEventListener("submit", (event) => {
  event.preventDefault();
  perform(async () => {
    const fields = new FormData(form);
    function result(prefix) {
      const number = (field) => fields.get(`${prefix}_${field}`) === "" ? null : Number(fields.get(`${prefix}_${field}`));
      return { reference: fields.get(`${prefix}_reference`).trim(), status: number("status"), latency_ms: number("latency") };
    }
    const protectedResult = result("protected");
    if (!protectedResult.reference && (protectedResult.status !== null || protectedResult.latency_ms !== null)) {
      throw new Error("ระบุเลขอ้างอิงหลักฐานของฝั่ง Protected");
    }
    const saved = await request("imports", {
      project_id: projectSelect.value, version: fields.get("version"), case: fields.get("case"),
      direct: result("direct"), protected: protectedResult.reference ? protectedResult : null,
    });
    dialog.close();
    statusLine.textContent = "บันทึกผลรายงานแล้ว";
    page = 1;
    await loadHistory(saved.id);
  }, byId("importError"));
});

render(null);
window.EdgeAuth.ready().then((user) => {
  if (!user || user.method === "ungated") {
    statusLine.textContent = "เข้าสู่ระบบด้วยบัญชีผู้ใช้หรือ Operation Key เพื่อดูรอบประเมิน";
    return;
  }
  perform(async () => {
    const data = await request("projects");
    for (const project of data.projects) projects.set(project.id, project);
    projectSelect.replaceChildren(...data.projects.map((project) => new Option(
      `${project.name} · ${project.environment}`, project.id,
    )));
    if (!projects.size) {
      projectSelect.append(new Option("ยังไม่มีโปรเจกต์", ""));
      statusLine.textContent = "ยังไม่มีโปรเจกต์ที่ผู้ดูแลลงทะเบียน";
      return;
    }
    projectContext();
    await loadHistory();
  });
});
