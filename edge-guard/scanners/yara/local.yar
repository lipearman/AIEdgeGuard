rule EdgeGuard_EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file (harmless)"
    strings:
        $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $a in (0..256)
}

rule EdgeGuard_Script_In_Upload
{
    meta:
        description = "Server script that runs commands from a request"
    strings:
        $php = "<?php" nocase
        $run = /\b(eval|assert|system|shell_exec|passthru|proc_open|popen)\s*\(\s*(base64_decode\s*\(\s*)?\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $jsp = "Runtime.getRuntime().exec(request.getParameter" nocase
    condition:
        filesize < 2MB and (($php and $run) or $jsp)
}
