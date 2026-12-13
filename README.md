# Local AI EdgeGuard

ระบบป้องกันเว็บและวิเคราะห์เหตุการณ์ด้วย AI ภายในเครื่อง: Traefik + CrowdSec ทำงานด่านหน้า ส่วน Ollama วิเคราะห์หลักฐานและเสนอการตอบสนองผ่าน Policy Engine

## ภาพตัวอย่าง

### Mission Control — มุมมองการป้องกัน 3 ชั้น

![LACD Mission Control พร้อมสถานะ HTTP-WAF, Network-IDS และ Host-EDR](docs/assets/examples/mission-control.jpg)

### Dashboard — AI Alert Triage Copilot

![Dashboard พร้อมคิว Wazuh และรายงานวิเคราะห์ภาษาไทยจาก Ollama](docs/assets/examples/dashboard-ai-triage.jpg)

ภาพหน้าจอเป็นตัวอย่าง ณ เวลาที่บันทึก ตัวเลขและสถานะอาจต่างจากระบบปัจจุบัน ดูรายละเอียดได้ที่ [Mission Control](docs/mission-control.md) และ [AI Triage](docs/ai-triage.md)

### Architecture — Flow ปัจจุบัน (13 พฤศจิกายน 2026)

![สถาปัตยกรรม LACD ปัจจุบัน: การป้องกัน 3 ชั้น, persist-first pipeline, request history, human approval และ AI Triage Copilot](docs/assets/examples/architecture-current.png)

ภาพนี้รวม HTTP-WAF, Suricata Network-IDS, Wazuh Host-EDR, การเก็บ HTTP request history และ AI Triage แบบ SSE/Redis cache แล้ว อ่านเส้นทางข้อมูลและข้อจำกัดใน [Architecture flow](docs/architecture-flow.md) ส่วนภาพรุ่นก่อนเก็บไว้เพื่ออ้างอิงประวัติ

## สถาปัตยกรรมปัจจุบัน

```text
HTTP: Internet / Tailscale → Traefik → CrowdSec AppSec / CRS → Protected apps
      Traefik access log → Request Collector → PostgreSQL request history

Events: CrowdSec LAPI → Watcher ───────────────────────┐
        Suricata EVE + Wazuh alerts → Sensor Ingestion ┴→ PostgreSQL (persist first)
        PostgreSQL outbox → Redis Streams → Worker / Analysis ↔ Local Ollama
        Analysis results → PostgreSQL → Detection + Decision / Policy Gate
        Policy → Human approval (default) → Defense Executor → CrowdSec IP ban / TTL

Memory: Analyzed incidents → Ollama embeddings → pgvector → Analysis context
Triage: Wazuh incidents → Priority queue → Cleaned context → Redis cache
        Cache hit → SSE report; miss/bypass → Local Ollama → SSE report + cache
```

Falco, YARA, Trivy, Nuclei และ Semgrep ส่งผลเข้าระบบเดียวกัน ดู [Security tools](docs/security-tools.md)

ตั้งค่าให้ใช้ LLM ภายนอกแทน Ollama ได้ โดยปิดบังข้อมูลก่อนส่งและจำกัดจำนวนครั้งต่อวัน ดู [External LLM](docs/external-llm.md)

LLM ไม่อยู่ในเส้นทางรอรับ HTTP request และไม่สั่งบล็อกโดยตรง Learning ใช้ RAG จากเหตุการณ์เก่า ไม่ได้ฝึกโมเดลใหม่

## ส่วนประกอบ

| ตำแหน่ง | หน้าที่ |
|---|---|
| `edge-guard/` | Gateway: Traefik, CrowdSec WAF, PostgreSQL/pgvector |
| `edge-ai/` | FastAPI, watcher/worker, 6 Agent roles, Dashboard/Mission |
| `lab/` | Juice Shop และ attacker ที่ใช้รายการเทคนิคตายตัว |
| `wazuh/` | Wazuh Manager + Windows/Ubuntu agents; ส่ง host alerts เข้า edge-ai แล้ว |
| `pilot/MIGRATION.md` | วิธีผูกแอปเข้ากับ gateway ทีละ route |
| `tools/` | ทดสอบ routing/false positives, ดู WAF log, จัดการ firewall |

## สถานะและ deployment

- โค้ดมี ingestion, analysis, campaigns, policy/approval, defense, Attack Lab, pgvector และ UI แล้ว
- Gateway ที่เครื่องนี้ใช้ config จาก `C:\Docker\gateway\` โดย repo เป็นแหล่งต้นฉบับ แก้และตรวจใน repo ก่อน sync ไป live
- edge-ai ใช้ compose ที่ `edge-ai/` และเชื่อม gateway network `gateway_gateway_net` กับ `edge_web`
- ค่าเริ่มต้น `DEFENSE_AUTO_EXECUTE=false`: ต้องอนุมัติการตอบสนอง ส่วน `ATTACK_ENABLED=false` ปิดการทดสอบ Lab
- API โดยตรงเปิดเฉพาะ `127.0.0.1:8099`; ทาง Tailnet ต้องผ่าน gateway ที่มี WAF + Basic Auth
- หน้า Mission ใหม่พร้อมภาพ 3D/Three.js และสถานะ HTTP-WAF + Network-IDS + Host-EDR: [docs/mission-control.md](docs/mission-control.md)
- เอกสารผลตรวจรอบก่อนและข้อจำกัด: [docs/current-status.md](docs/current-status.md)
- ประวัติ migration และผลทดสอบก่อนหน้า: [docs/gateway-migration.md](docs/gateway-migration.md)

หน้าใช้งานบนเครื่อง:

- Dashboard: `http://127.0.0.1:8099/dashboard`
- Mission: `http://127.0.0.1:8099/mission`
- Health: `http://127.0.0.1:8099/health`
- API docs: `http://127.0.0.1:8099/docs`

ทาง Tailnet ใช้ `https://llm-server.tail923b9a.ts.net:8443/AIEdgeGuard/mission` หรือ alias `/aiedge/mission` ผ่าน gateway ที่ตั้งค่าไว้แล้ว

## กติกาการตอบสนอง

- Policy อนุญาตอัตโนมัติเฉพาะ `temporary_ip_block` ตามชนิดเหตุการณ์, confidence และ severity ที่กำหนด
- IP เป้าหมายต้องตรงกับ source IP ของเหตุการณ์ ข้อเสนอ IP อื่นจะถูกปฏิเสธ
- IP ภายใน, Tailscale, loopback และ IPv6 ภายในต้องให้คนอนุมัติ
- `needs_human_review` หรือ `prompt_injection_suspected` ห้ามทำอัตโนมัติ
- บล็อกเริ่มต้น 15 นาที สูงสุดตาม policy 1 ชั่วโมง และมี cooldown 30 นาทีจากเวลาที่ execute สำเร็จ
- คำขออนุมัติและปฏิเสธเปลี่ยนสถานะแบบ atomic ป้องกันการ execute ซ้ำ
- ถ้าคำตอบจาก enforcement หาย สถานะเป็น `execution_unknown` ต้องตรวจ CrowdSec ก่อนตัดสินใจต่อ

## การพัฒนาและทดสอบ

```powershell
uv venv .venv
uv pip install --python .venv/Scripts/python.exe -r edge-ai/api/requirements.txt
.venv/Scripts/python.exe -m unittest discover -s edge-ai/api/tests -v
```

ชุดทดสอบไม่ส่งคำสั่งบล็อกจริง ตั้ง `EDGEGUARD_TEST_DATABASE_URL` ให้เป็น PostgreSQL ทดสอบแยก ชื่อฐานข้อมูล `edgeguard_test` เพื่อรัน integration tests ครบ ชุด integration จะล้างข้อมูลในฐานทดสอบนี้ทุกกรณี

ทดสอบ Mission ด้วย Playwright + Chrome ที่ติดตั้งแล้ว:

```powershell
python edge-ai/api/tests/verify_mission.py
python edge-ai/api/tests/verify_dashboard.py
python edge-ai/api/tests/verify_triage.py
python edge-ai/api/tests/verify_intelligence.py
python edge-ai/api/tests/verify_reviews.py
```

สคริปต์จำลอง API ทั้งหมด ไม่ยิงโจมตีจริง และเก็บภาพที่ `.artifacts/`

Dashboard ใหม่รองรับ responsive 3D, server paging, ค้นหา/กรองข้อมูล และเปิดดู request headers หรือ packet/payload ที่ sensor บันทึกไว้ พร้อม export JSON ดูข้อจำกัดการเก็บข้อมูลและวิธีตั้งค่าได้ที่ [Dashboard](docs/dashboard.md) (ภาพทดสอบ Dashboard อยู่ที่ `.impeccable/review/`)

แท็บ [AI Triage Copilot](docs/ai-triage.md) เลือก Wazuh alert แล้วสตรีมบทวิเคราะห์ภาษาไทย/อังกฤษจาก Ollama พร้อมดู cleaned payload, เลือกโมเดลที่ติดตั้ง, hostname hint และ Redis cache/bypass โดยไม่แก้ไขคำตัดสินเดิม

ตรวจ compose โดยไม่แสดง secrets:

```powershell
docker compose -f edge-ai/docker-compose.yml config --quiet
docker compose --env-file C:/Docker/gateway/.env -f edge-guard/docker-compose.yml config --quiet
```

Compose gateway ผูกกับ network และไฟล์ของแอปอื่นบนเครื่องนี้ การย้ายเครื่องต้องปรับ external networks, host paths, Tailscale IP และ credentials ให้ตรงก่อนใช้งาน `.env` ห้าม commit

## งานต่อยอด

เริ่มเฟสพื้นฐาน V2 แล้ว: [Intelligence และ Investigation](docs/v2-foundation.md) เพิ่ม CISA KEV อัปเดตรายวัน, CPU traffic baseline, candidate timeline และหลักฐานประกอบการตรวจสอบ ดูสิ่งที่ส่งมอบกับงานลำดับถัดไปใน [Roadmap V2](docs/roadmap-v2.md)

Release 2A เพิ่ม [Analyst Feedback และ Reviewed AI Memory](docs/analyst-reviews.md): ตรวจ TP/FP/Unknown พร้อมประวัติ revision และใช้เฉพาะ latest True Positive ใน RAG โดยเก็บ raw evidence, ผล AI และ legacy vectors เดิมไว้

Release 2B เพิ่ม [Asset Inventory และ explicit mappings](docs/asset-inventory.md): ทะเบียน host/application/service, owner/criticality, OS/software version, ประวัติ revision และผูก route ไปยัง parent host เพื่อประกอบ candidate timeline เปิดที่ `/AIEdgeGuard/dashboard#assets`

Release 2C.1 เพิ่ม [FIRST EPSS](docs/epss-intelligence.md) ใน Intelligence: ค้นคะแนนราย CVE, แยก probability/percentile, cache 24 ชั่วโมง และอ้างอิง snapshot ที่เก็บไว้ โดย Fetch ใช้ Operation Key

เฟส2 เพิ่มครบส่วน [Source Library และ Applicability](docs/phase2-source-library.md): NVD/CVE, MITRE ATT&CK, DROP IPv4/IPv6, CPE/version checks ที่ผูก Asset revision กับ NVD snapshot และ provenance ของพรอมป์/model/source เปิดที่ `/AIEdgeGuard/dashboard#sources` โดยข้อมูล/ตัวตนยังเป็น operator-attested และกรณีเงื่อนไขไม่รองรับต้องตรวจเพิ่ม

เฟส3A: [ชุดข้อมูลและ CPU replay สำหรับวัดผล](docs/behavior-evaluation.md) เพิ่ม collector continuity, immutable HTTP window snapshots, label history และเปรียบเทียบ median/MAD กับ EWMA แบบแยกข้อมูลตามเวลา ใช้ผ่านแท็บ **Evaluation** ที่ `/AIEdgeGuard/dashboard#evaluation` หรือ API/CLI ได้แล้ว; ยังไม่มีผล benchmark จริงจนผู้ดูแลจัดประเภทข้อมูลครบ

เฟส3B: [Candidate case graphs](docs/candidate-case-graphs.md) เพิ่มกราฟหลักฐานใน **Traffic/Incidents → Inspect** พร้อมประเภท/เหตุผลของเส้นเชื่อม เวลาเกิดเหตุเทียบเวลารับเข้า และ snapshot ที่เก็บสมาชิกกับ asset revision ไว้ตรวจย้อนหลัง ความสัมพันธ์ยังไม่ใช่การยืนยัน causal attack chain

เฟส3C: [ตรวจความสอดคล้องของหลักฐานและความเห็นผู้ตรวจ](docs/case-evidence-checks.md) เพิ่มผลตรวจแยกจากตัวสร้างกราฟ ระบุข้อมูลเปลี่ยน/ขาด/ขัดแย้ง เก็บ report และ review revision แบบแก้ย้อนหลังไม่ได้ เปิดใน case ที่บันทึกแล้วผ่าน **Evidence consistency & analyst review** โดยยังไม่อ้างว่าชื่อผู้ตรวจหรือแหล่งหลักฐานได้รับการยืนยันอย่างอิสระ

เฟส3D: [Input drift และ coverage](docs/input-drift.md) เพิ่มการเปรียบเทียบปริมาณ request/สัดส่วน error กับ training ที่ตรึงไว้ใน replay report ใหม่ แสดงข้อมูลขาด feature ไม่ครบ และรายงานเก่าตามจริง โดยไม่ยืนยัน model drift หรือเปลี่ยน threshold/โมเดลอัตโนมัติ

1. ขยาย Network-IDS จาก WSL eth0 ไปยัง Windows/LAN ด้วยการ mirror หรือ routing ที่กำหนดชัดเจน
2. ตรวจ firewall จากเครื่อง Tailnet อีกเครื่อง (การทดสอบจากเครื่องเดียวกันไม่ยืนยัน remote filtering)
3. วัด false positives และประสิทธิภาพจาก traffic จริงก่อนเปิด auto-execution
4. Pin image และ Python dependencies สำหรับ release ที่ทำซ้ำได้

ดูแผนเดิมได้ที่ [feasibility study](docs/feasibility-study.md) และ [reference plan](docs/reference-chatgpt-plan.md) โดยใช้โค้ดและ current-status เป็นหลักเมื่อต่างจาก roadmap เก่า
