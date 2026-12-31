rule VET_Installer_Behaviour
{
    meta:
        id = "VET-YARA-004"
        severity = "medium"
        description = "Installer or script creates services, silently installs packages or elevates privileges"
        category = "installer_behaviour"
        author = "vet"
        license = "Project-local (VET repository)"

    strings:
        $sc_create = /\b(sc|sc\.exe)\s+create\b/ nocase
        $new_service = /\bnew-service\b/ nocase
        $reg_add = /\breg(\.exe)?\s+add\b/ nocase
        $msiexec = /\bmsiexec(\.exe)?\b/ nocase
        $silent = /(\/(qn|quiet|silent)\b|\s--silent\b)/ nocase
        $start_process = /\bstart-process\b/ nocase
        $runas = /-verb\s+runas\b/ nocase

    condition:
        $sc_create
        or $new_service
        or ($reg_add and $silent)
        or ($msiexec and $silent)
        or ($start_process and $runas)
}
