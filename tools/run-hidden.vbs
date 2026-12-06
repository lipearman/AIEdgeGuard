' run-hidden.vbs — รันคำสั่งใดๆ แบบไม่แสดง console window
' ใช้: wscript.exe run-hidden.vbs "<คำสั่งทั้งบรรทัด>"
' ตัวอย่าง:
'   wscript.exe run-hidden.vbs "powershell -NoProfile -ExecutionPolicy Bypass -File tools\lockdown_tailnet_ports.ps1"
'   wscript.exe run-hidden.vbs "curl.exe -s -m 8 -o C:\tools\traefik\logs\lapi_test.txt http://127.0.0.1:8085/health"
' หมายเหตุ: ต้องใช้พาธแบบ absolute ทั้งหมด (wscript ไม่มี working directory เดิม)
Option Explicit
Dim shell, cmd
If WScript.Arguments.Count = 0 Then
  WScript.Echo "usage: run-hidden.vbs <command>"
  WScript.Quit 1
End If
cmd = WScript.Arguments(0)
Set shell = CreateObject("WScript.Shell")
' 0 = hidden window, False = ไม่รอให้จบ (เปลี่ยนเป็น True ถ้าต้องการรอ)
shell.Run cmd, 0, False
