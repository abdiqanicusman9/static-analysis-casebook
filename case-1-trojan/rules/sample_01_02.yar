import "pe"

rule Sample_01_02_Packed
{
    meta:
        description = "The UPX-packed sample I analysed, by import hash and what is left of its strings"
        author = "Abdikani Osman"
        sha256 = "c876a332d7dd8da331cb8eee7ab7bf32752834d4b2b54eaa362674a2a48f64a6"
        reference = "Practical Malware Analysis, Lab01-02.exe"
    strings:
        // UPX compresses, so the web address survives only in pieces
        $service = "MalService" ascii
        $url1 = "http://w" ascii
        $url2 = "warean" ascii
        $url3 = "ysisbook.co" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 20KB and
        (pe.imphash() == "096aa05b8a2e1f2dc66fc73a1a978a7b" or ($service and 2 of ($url*)))
}

rule Sample_01_02_Unpacked
{
    meta:
        description = "The same program after unpacking, when its strings are whole"
        author = "Abdikani Osman"
        reference = "Practical Malware Analysis, Lab01-02.exe"
    strings:
        $service = "MalService" ascii wide nocase
        $site = "malwareanalysisbook.com" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 200KB and all of them
}

rule UPX_Packed_Service_With_Internet
{
    meta:
        description = "Hunting rule: UPX-packed, can install a service and go online. Look at each hit by hand"
        author = "Abdikani Osman"
    condition:
        uint16(0) == 0x5A4D and
        for any s in pe.sections : (s.name == "UPX0" and s.raw_data_size == 0) and
        pe.imports(/advapi32/i, /^CreateService[AW]$/) > 0 and
        pe.imports(/wininet|winhttp|urlmon/i, /./) > 0
}
