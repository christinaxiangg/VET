rule VET_Persistence_Mechanism
{
    meta:
        id = "VET-YARA-003"
        severity = "medium"
        description = "Persistence configuration such as Run keys, scheduled tasks, cron or startup entries"
        category = "persistence"
        author = "vet"
        license = "Project-local (VET repository)"

    strings:
        $run_key = /currentversion\\run(once)?\b/ nocase
        $schtasks = /\b(schtasks(\.exe)?\s+\/create|register-scheduledtask)\b/ nocase
        $crontab = /\bcrontab\s+-/ nocase
        $systemd = /\bsystemctl\s+enable\b/ nocase
        $startup = /(\\start menu\\programs\\startup\b|startup\s+folder\b)/ nocase

    condition:
        any of ($run_key, $schtasks, $crontab, $systemd, $startup)
}
