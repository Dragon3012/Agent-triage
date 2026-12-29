rule Triage_Family_Rule {
    meta:
        description = "Auto-generated family rule (target TPR>=90%, FPR=0)"
    strings:
        $s0 = "MOCK_BEACON_CFG_TOKEN_v2" ascii wide
        $s1 = "HKEY_CURRENT_USER\\Software\\LabMock\\Run" ascii wide
        $s2 = "SYNTH_MUTEX_HUTECH_LAB_01" ascii wide
        $s3 = "CMP198_SYNTH_FAMILY_ALPHA" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 46KB and 2 of them
}
