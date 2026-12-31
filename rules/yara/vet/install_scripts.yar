rule VET_Install_Curl_Wget_Pipe_Shell
{
    meta:
        id = "VET-YARA-002"
        severity = "high"
        description = "Install script downloads and pipes remote content directly into a shell"
        category = "install_scripts"
        author = "vet"
        license = "Project-local (VET repository)"

    strings:
        $download = /\b(curl|wget)\b\s+/ nocase
        $pipe_shell = /\|\s*(sudo\s+)?(sh|bash|zsh|dash|python[0-9.]*|pwsh|powershell)\b/ nocase

    condition:
        $download and $pipe_shell
}
