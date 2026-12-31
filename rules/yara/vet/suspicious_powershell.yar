rule VET_Suspicious_PowerShell_Download_Execute
{
    meta:
        id = "VET-YARA-001"
        severity = "medium"
        description = "Suspicious PowerShell download/execute, hidden window or encoded command behavior"
        category = "suspicious_powershell"
        author = "vet"
        license = "Project-local (VET repository)"

    strings:
        $ps = /(powershell|pwsh)(\.exe)?/ nocase
        $enc = /(-enc|-encodedcommand)\b/ nocase
        $hidden = /-w(indowstyle)?\s+hidden\b/ nocase
        $iex = /\b(iex|invoke-expression)\b/ nocase
        $download = /(downloadstring|downloadfile|invoke-webrequest|net\.webclient)/ nocase
        $from64 = /frombase64string/ nocase

    condition:
        $ps and (
            ($download and ($iex or $from64 or $enc or $hidden))
            or ($hidden and ($iex or $enc or $download))
        )
}
