Tool: built-in image_gen
Output: lacd-end-to-end-defense-3d.png

## Generation prompt

Use case: infographic-diagram.
Create ONE large, exceptionally clear high-resolution Thai educational process infographic rendered in charming premium 3D cartoon style. Landscape canvas approximately 3:2 with enough vertical room for FOUR orderly horizontal bands. Topic: actual end-to-end workflow of LACD / Local AI Cyber Defense (EdgeGuard). This must be a connected PROCESS FLOW, not a collection of unrelated feature cards. Use large Thai text, clear numbered steps, spacious diagram lanes, thick arrowheads with unambiguous direction and no crossing through labels.
Style: rounded clay 3D miniature hackers, packet streams, gateway shield, network sensor, host laptop, local AI robot, human security operator, databases and clock; midnight navy background, cyan/teal event arrows, coral red attack arrows, amber response arrows. Inviting but technically credible. Large bold white Thai type. Text legibility takes priority over decoration.

TITLE verbatim: "LACD: จากการโจมตี สู่การป้องกัน"
Subtitle: "เห็นทุกขั้นตอน ตั้งแต่ดักจับเหตุการณ์จนถึงตอบสนอง"
Make a very obvious reading guide: "อ่านจากบนลงล่าง • แต่ละแถวจากซ้ายไปขวา"

BAND A full width, heading "1  การโจมตีและเครื่องมือตรวจจับ".
Three PARALLEL lanes, each left-to-right with a red attack source, cyan detector, then a small alert document on its right:
Lane A: title "โจมตีเว็บ"; examples "SQL Injection • XSS • สแกนหาไฟล์ลับ"; clear path into "Traefik → CrowdSec WAF". Show a shield stopping a bad request; green separate small arrow from shield to "เว็บแอปที่ป้องกัน". Detector caption "กรองคำขอตามกฎ พร้อมส่งแจ้งเตือน". This explicitly communicates immediate rule-based WAF blocking can occur BEFORE AI.
Lane B: title "ทราฟฟิกเครือข่ายน่าสงสัย"; examples "สแกนพอร์ต • รูปแบบบุกรุก"; arrow into a PASSIVE sensor labeled "Suricata IDS"; caption "ตรวจแพ็กเก็ตและแจ้งเตือน"; small scope badge "เฉพาะจุดที่ติดตั้งเซนเซอร์". Do not show Suricata blocking.
Lane C: title "เหตุผิดปกติบนเครื่อง"; examples "ล็อกอินผิดปกติ • ไฟล์ถูกเปลี่ยน"; arrow into laptop agent labeled "Wazuh Agent → Manager"; caption "ตรวจเหตุการณ์และความสมบูรณ์ไฟล์". Treat these as suspicious symptoms, not guaranteed proof of an attack.
All three alert documents have separate cyan arrows converging DOWN into next band. Never connect WAF -> Suricata -> Wazuh in series; these are different observations.

BAND B full width, two large connected stages left-to-right:
"2  รวบรวมและคัดกรองเหตุการณ์"
Below: "Watcher / Telemetry"
Below: "ตรวจรูปแบบ • ตัดเหตุซ้ำ • เลือกเหตุสำคัญ"
Mini flow visually explicit: "PostgreSQL: บันทึกก่อน" → "Redis Streams: เข้าคิว" → "Worker".
Cyan arrow into:
"3  AI วิเคราะห์หลักฐาน"
Robot with local server labeled "Analysis Agent + Ollama".
Three short output bullets: "จำแนกประเภทการโจมตี", "ประเมินความรุนแรงและความมั่นใจ", "สรุปเหตุผลและเสนอการตอบสนอง".
Small badge: "AI ทำงานในเครื่อง".
Prominent small safety line: "AI วิเคราะห์และเสนอ ไม่สั่งบล็อกโดยตรง".
Under AI an attached subordinate small node "Detection Agent: จัดกลุ่มเหตุที่เกี่ยวข้อง", shown as an optional side analysis branch, NOT a mandatory serial policy step.
Cyan downward connector from AI routes cleanly to the LEFT of next band, with a clear label "ผลวิเคราะห์".

BAND C full width, three stages left-to-right with clear amber arrows:
"4  ตรวจนโยบายความปลอดภัย"
Node "Decision Agent / Policy Gate"
Short lines: "ตรวจ IP ต้นทางและช่วงที่คุ้มครอง", "ตรวจความมั่นใจและการบล็อกซ้ำ".
Arrow to:
"5  ผู้ดูแลพิจารณา"
Human operator examining an incident evidence card.
Labels "Mission Control", "อนุมัติ / ปฏิเสธ".
Badge "ค่าเริ่มต้น: Dry-run / รออนุมัติ".
Only the "อนุมัติ" arrow continues to next node; a small separate "ปฏิเสธ" branch points down to the audit stage, NOT to enforcement.
Arrow to:
"6  ตอบสนองตามที่อนุมัติ"
Node "Defense Executor → CrowdSec"
Show timed IP block shield and clock.
Lines "บล็อก IP ชั่วคราวตามเวลา", "ปลดบล็อกเมื่อครบกำหนด".
Small note "ไม่มี IP ผู้โจมตีที่ยืนยันได้ → ให้ผู้ดูแลตรวจสอบ".
One amber return connector along the OUTSIDE RIGHT MARGIN from stage 6 back to CrowdSec WAF in band A, with a clear arrowhead at WAF and label "ส่งคำสั่งบล็อกกลับไปที่ด่านหน้า". Route this outside the cards without crossing text. This applies enforcement at gateway, not full LAN quarantine.

BAND D full width final stage:
"7  บันทึกผลและใช้บริบทเดิม"
Database and dashboard miniatures labeled "PostgreSQL / Audit" and "Mission Control".
Short text: "เก็บหลักฐาน • ผลวิเคราะห์ • การอนุมัติ • ผลการตอบสนอง".
Attached memory node "Learning Agent + pgvector".
Short text "ค้นเหตุการณ์คล้ายกันด้วย RAG".
Dashed cyan feedback arrow from memory to stage 3 AI along outside LEFT MARGIN, label "บริบทจากเหตุการณ์ที่ผ่านมา".
Small note "ใช้ข้อมูลประกอบการวิเคราะห์ ไม่ใช่ฝึกโมเดลใหม่".
Both approved-response results and rejected decisions connect into this final audit stage.

BOTTOM compact legend: "แดง = การโจมตี   ฟ้า = เหตุการณ์และการวิเคราะห์   ส้ม = การตอบสนองที่อนุมัติ"
Footer: "ตัวอย่างเส้นทางตามระบบ LACD ปัจจุบัน • การมองเห็นขึ้นกับเซนเซอร์และการตั้งค่า"
Technical invariants: attacks are examples only, not detection guarantees; no cloud AI, no all-seeing LAN capture, no claims that AI itself detects all raw packets, no all-six-agents-as-LLMs, no autonomous model-to-firewall commands, no malware removal or endpoint isolation or DDoS protection claims, no exploit payloads, no invented live counts. Exact Thai spelling. Make the numbered end-to-end flow easy for a nontechnical Thai audience to follow.

## Connector refinement

Edit this infographic with minimal precise CONNECTOR corrections only. Preserve all Thai text, all seven numbered panels, 3D artwork, colors, typography and overall layout. Essential: correct arrow endpoints and direction, no bypassed processing steps.
1. Three cyan sensor alert outputs from stage 1 currently converge into a downward arrow that enters stage 3 AI. REMOVE that downward arrow into stage 3. Instead route the converged cyan line horizontally LEFT in the gap above panels 2 and 3, then down with an arrowhead into the TOP edge of stage 2 Watcher / Telemetry. Thus ALL three sensor sources -> stage 2 -> existing stage 2 right arrow -> stage 3. Keep sensor outputs and existing 2->3 arrow. No direct 1->3 arrow.
2. Cyan "ผลวิเคราะห์" connector currently points from stage 3 down into stage 5. Remove that arrow into stage 5. Route stage 3 output LEFT through the gap above stages 4 and 5, then down with an arrowhead into TOP of stage 4 Decision Agent / Policy Gate. Move "ผลวิเคราะห์" label to this clear horizontal path. Preserve amber 4->5 and 5->6. Main flow must be 3->4->5->6, never 3->5.
3. Amber response return path from stage 6 currently ends at the protected green web application. Remove arrowhead/connection into the green app. Route its final segment above the top row as needed to END at the TOP EDGE of "Traefik → CrowdSec WAF" blue node, with clear arrowhead pointing INTO WAF. Preserve green WAF->app traffic arrow. Return block commands must target WAF, not app.
4. Dashed cyan memory return on outside left currently ends at stage 2. Remove its arrowhead into stage 2. Instead make a complete dashed cyan path from stage 7 Learning Agent memory along an outside margin / empty panel gap to the edge of stage 3 Analysis Agent, arrowhead pointing INTO stage 3. Label remains "บริบทจากเหตุการณ์ที่ผ่านมา". Do not point memory context at ingestion.
Keep everything else unchanged. If routing space is insufficient, modestly increase gutters while preserving content size and legibility. Every connector must have a clear connected source and target, no line through text.
