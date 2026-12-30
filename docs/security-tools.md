# เครื่องมือตรวจสอบความปลอดภัย

ทุกเครื่องมือทำได้แค่ **ตรวจและรายงาน** ไม่มีตัวไหนบล็อก ลบไฟล์ หรืออัปเดตแอปเอง ผลทั้งหมดเข้า AIEdgeGuard: กฎจัดลำดับ → AI สรุป → คนตัดสินใจ

| เมื่อไร | เครื่องมือ | ตรวจอะไร | รันที่ไหน |
|---|---|---|---|
| ก่อน deploy | Semgrep 1.188.0 | โค้ดใน `edge-ai` และ `edge-guard` | PC ผู้พัฒนา |
| ก่อน deploy และ 03:15 ทุกคืน | Trivy 0.76.2 | image ที่รันอยู่และแพ็กเกจ Ubuntu | server |
| ทุกวันอาทิตย์ 05:00 | Nuclei 3.11.1 | เว็บที่เปิดสาธารณะ ผ่านช่องรับ Funnel ของ gateway แล้วยิงซ้ำข้อที่เจอจากอินเทอร์เน็ต | server |
| ตลอดเวลา | Falco 0.45.2 | พฤติกรรมในเครื่องและทุก container | server |
| ทุก 30 วินาที | YARA 4.5.4 + YARA Forge core | ไฟล์อัปโหลดของ Sarentour, Helpdesk, ERPNext | server |
| ตลอดเวลา | Wazuh, Suricata | host และเครือข่าย (มีอยู่เดิม) | server |

เวลาเป็นเวลาไทย ไม่สแกน Attack Lab เพราะตั้งใจให้มีช่องโหว่ Nikto และ OWASP ZAP ไม่ได้ติดตั้ง: Nikto ซ้ำกับ Nuclei ส่วน ZAP แบบเต็มอาจแก้ข้อมูล จึงควรใช้กับระบบทดสอบเท่านั้น

## กฎจัดลำดับ

| ระดับ | เงื่อนไข |
|---|---|
| critical | CVE อยู่ในรายการที่มีการโจมตีจริง (CISA KEV) หรือ Falco ระดับ Critical ขึ้นไป |
| high | CVE วิกฤตที่มีตัวแก้ในแอปที่เปิดสาธารณะ, YARA เจอไฟล์ต้องสงสัย, Falco Warning/Error, Semgrep ERROR |
| medium | CVE วิกฤตที่มีตัวแก้ในแอปภายใน, Nuclei ที่ WAF กันไว้ได้, Falco Notice |

Trivy ส่งเฉพาะ CVE ใหม่ที่เข้าเงื่อนไข รายงานเต็มอยู่ที่ `~/aiedge-security/trivy/` Falco รวมเหตุการณ์ซ้ำจาก process เดิมเป็นหนึ่งรายการต่อชั่วโมง และไม่มีรายการไหนใส่ IP ผู้โจมตี จึงไม่มีทางถูกบล็อกอัตโนมัติ

ชื่อ container และชื่อไฟล์อัปโหลดแสดงเฉพาะบนหน้าเว็บ ไม่ส่งให้ LLM ภายนอก

## ใช้งาน

```powershell
bash edge-guard/scanners/predeploy.sh            # ตรวจและ build ยังไม่ deploy
bash edge-guard/scanners/predeploy.sh --deploy   # ตรวจผ่านแล้ว deploy
```

ทดสอบว่าระบบทำงานครบทุกขั้นด้วยคำสั่งเดียว (ราว 1–2 นาที ใช้ AI 1 ครั้ง):

```powershell
ssh ai-edge-server python3 aiedge-security/scanners/pipeline_test.py
```

คำสั่งนี้ส่ง finding จำลองผ่านเส้นทางเดียวกับสแกนเนอร์จริง คือ โฟลเดอร์ sensor → ฐานข้อมูล → คิว → AI → ตรวจการอ้างหลักฐาน → policy แล้วบอก PASS/FAIL ทีละขั้น ข้อมูลจำลองไม่มี IP จึงไม่มีการบล็อก และถูกลบเมื่อจบ ไม่ครอบคลุมตัว Suricata, Wazuh, WAF และการบล็อกจริง

บน server รันเองทุกวัน 07:00 น. (cron ที่ลงท้าย `# edgeguard-selftest`) ผลเต็มอยู่ใน `~/aiedge-security/logs/pipeline-test.log` และผลล่าสุดแสดงที่ Dashboard ช่อง PIPELINE TEST: `PASSED`, `FAILED` พร้อมชื่อขั้นที่ติด หรือ `OVERDUE` ถ้าไม่มีผลใหม่เกิน 26 ชั่วโมง

กฎ Suricata (ET Open) อัปเดตเองทุกวัน 06:30 น. ด้วย `suricata-rules.sh` ซึ่งตรวจกฎใหม่ก่อนสลับ โหลดโดยไม่รีสตาร์ต และกลับไปใช้ชุดเดิมเองถ้า Suricata โหลดไม่ครบ ผลอยู่ใน `~/aiedge-security/logs/suricata-rules.log` ถ้าอัปเดตไม่ได้ติดกัน 7 วัน Alert Flow จะเตือน

ติดตั้งหรืออัปเดตบน server: คัดลอก `edge-guard/scanners/` ไปที่ `~/aiedge-security/scanners/` แล้วรัน `install.sh` (ไม่ใช้ sudo)

ถอนออก: `docker rm -f aiedge-falco aiedge-yara` แล้วลบบรรทัดที่ลงท้าย `# edgeguard-scanners` ใน `crontab -e`

## ข้อควรรู้

- **Falco มีสิทธิ์สูง** เพราะต้องเห็นทุก system call และอ่าน Docker socket เพื่อรู้ชื่อ container จึงไม่ให้ต่อเครือข่ายเลย
- **Nuclei เปิดใช้แล้ว เจ้าของอนุมัติเมื่อ 13 ธ.ค. 2026** ปิดได้โดยลบไฟล์ `~/aiedge-security/nuclei/own-ip-exemption-approved` แล้วรัน `install.sh` สคริปต์ลดการป้องกันชั่วคราว คือเพิ่ม public IP ของเราใน CrowdSec allowlist ชั่วคราวระหว่างสแกน และลบเมื่อจบ (หมดอายุเองใน 5 ชั่วโมง) แล้วยิงซ้ำเฉพาะข้อที่เจอเพื่อดูว่า WAF กันได้ไหม ถ้ารอบนี้ทำให้ IP ของเราถูกแบน จะปลดให้ ระหว่างสแกน ทุกเครื่องที่ใช้อินเทอร์เน็ตเส้นเดียวกันจะไม่ถูก CrowdSec บล็อก
- **YARA เป็นการเทียบรูปแบบ** เตือนผิดได้ และไม่ลบไฟล์
- **อัปเดตเวอร์ชัน:** ทุก image ระบุ digest ไว้ เพราะ Trivy เคยถูกแทรกมัลแวร์ในเดือนมีนาคม 2026 ต้องเปลี่ยนเองหลังตรวจประกาศ
- **อย่ายิง Nuclei ทั้งชุดผ่าน Funnel** เพราะหลังราว 3,000 คำขอ ทางเข้าของ Tailscale จะเลิกตอบ IP ของเราจนกว่าจะหยุดยิง ถ้ารอบไหนยิงไม่ครบ 90% หน้าเว็บจะแสดงว่าสแกนไม่สำเร็จ
