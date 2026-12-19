/*
  Example PyDisk YARA rules. A match is an INDICATOR requiring investigation, not proof of malware.
*/
rule EICAR_Test_File {
    meta:
        description = "Standard antivirus test string (harmless)"
        author = "PyDisk"
        severity = "info"
        reference = "https://www.eicar.org/"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii
    condition:
        $eicar
}

rule Mimikatz_Strings {
    meta:
        description = "Strings associated with the mimikatz credential tool (also appear in AV signatures and write-ups)"
        severity = "high"
    strings:
        $a = "sekurlsa::logonpasswords" ascii wide nocase
        $b = "mimikatz" ascii wide nocase
        $c = "gentilkiwi" ascii wide nocase
        $d = "privilege::debug" ascii wide nocase
    condition:
        2 of them
}

rule PowerShell_Encoded_Command {
    meta:
        description = "PowerShell invoked with encoded command / hidden window flags"
        severity = "medium"
    strings:
        $a = /powershell(\.exe)?\s+(-\w+\s+)*-(e|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{20,}/ ascii wide nocase
        $b = "-WindowStyle Hidden" ascii wide nocase
    condition:
        $a or ($b and uint16(0) != 0x5A4D)
}

rule UPX_Packed_PE {
    meta:
        description = "PE sections named UPX0/UPX1 (packer; also used by legitimate software)"
        severity = "low"
    strings:
        $u0 = "UPX0" ascii
        $u1 = "UPX1" ascii
    condition:
        uint16(0) == 0x5A4D and all of them
}

rule Reverse_Shell_Commands {
    meta:
        description = "Common reverse shell one-liners"
        severity = "medium"
    strings:
        $a = "bash -i >& /dev/tcp/" ascii
        $b = "nc -e /bin/sh" ascii
        $c = "/bin/sh -i" ascii
        $d = "socket.socket(socket.AF_INET" ascii
        $e = "curl http" ascii
    condition:
        any of ($a, $b, $c) or ($d and $e)
}

rule Ransom_Note_Keywords {
    meta:
        description = "Ransom note wording (weak indicator; verify manually)"
        severity = "medium"
    strings:
        $a = "your files have been encrypted" ascii wide nocase
        $b = "bitcoin" ascii wide nocase
        $c = "decrypt" ascii wide nocase
    condition:
        $a and ($b or $c)
}
