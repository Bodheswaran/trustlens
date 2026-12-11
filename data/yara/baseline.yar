/* Baseline deterministic YARA-X rules for TrustLens (safe synthetic signatures only). */

rule EICAR_Test_File : malware_family test_signature
{
    meta:
        rule_id = "DL-008"
        severity = "critical"
        malware_family = "true"
        description = "Standard EICAR anti-malware test string"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $eicar
}

rule Packer_UPX_Signature : packer
{
    meta:
        rule_id = "DL-004"
        severity = "medium"
        malware_family = "false"
        description = "UPX packer section markers"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_magic = "UPX!" ascii
    condition:
        ($upx0 and $upx1) or $upx_magic
}

rule Suspicious_Crack_Strings : crack_indicator
{
    meta:
        rule_id = "DL-010"
        severity = "medium"
        malware_family = "false"
        description = "Common software tampering or license bypass markers"
    strings:
        $s1 = "LICENSE KEYGEN" nocase ascii wide
        $s2 = "CRACKED BY" nocase ascii wide
        $s3 = "HWID BYPASS" nocase ascii wide
        $s4 = "PATCH APPLIED SUCCESSFULLY" nocase ascii wide
    condition:
        any of them
}

rule Suspicious_Script_Launch_Strings : script_indicator
{
    meta:
        rule_id = "DL-007"
        severity = "medium"
        malware_family = "false"
        description = "Encoded or hidden command-line launcher indicators"
    strings:
        $ps_enc = "-EncodedCommand" nocase ascii wide
        $ps_hidden = "-WindowStyle Hidden" nocase ascii wide
        $ps = "powershell" nocase ascii wide
        $run_key = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase ascii wide
    condition:
        $ps_enc or $ps_hidden or ($ps and $run_key)
}
