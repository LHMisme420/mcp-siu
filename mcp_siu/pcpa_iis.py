"""Defensive IIS behavioral indicator interpretation."""

import ntpath

SECURITY = "Security"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"

REVIEW_PROCESSES = frozenset({
    "powershell.exe",
    "pwsh.exe",
    "certutil.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
})


def basename(value):
    if not isinstance(value, str):
        return ""
    return ntpath.basename(
        value.strip().strip('"')
    ).casefold()


def indicator(event):
    channel = event["channel"]
    event_id = event["event_id"]
    data = event["data"]

    if channel == SECURITY and event_id == 4688:
        parent = basename(data.get("ParentProcessName"))
        child = basename(data.get("NewProcessName"))

    elif channel == SYSMON and event_id == 1:
        parent = basename(data.get("ParentImage"))
        child = basename(data.get("Image"))

    else:
        parent = child = ""

    if parent == "w3wp.exe" and child in REVIEW_PROCESSES:
        return (
            "web_shells",
            "IIS_WORKER_SUSPICIOUS_CHILD_PROCESS",
        )

    if channel == DEFENDER and event_id == 5007:
        new = data.get("New Value", "")

        if isinstance(new, str):
            normalized = new.casefold().replace("/", "\\")

            if "\\exclusions\\" in normalized:
                return (
                    "defender_configuration",
                    "DEFENDER_EXCLUSION_CONFIGURATION_CHANGED",
                )

    return None
