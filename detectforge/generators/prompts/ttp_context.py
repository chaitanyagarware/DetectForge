"""Local ATT&CK context snippets for prompt enrichment."""

TTP_CONTEXT: dict[str, str] = {
    "T1059.001": (
        "PowerShell detections commonly use process creation, command line, "
        "PowerShell operational logs, and script block logging."
    ),
    "T1003.001": (
        "LSASS credential dumping detections commonly use process access telemetry, "
        "suspicious dump file creation, and command line tools such as procdump."
    ),
    "T1078": (
        "Valid account abuse detections commonly use authentication telemetry, "
        "impossible travel, anomalous source hosts, and privilege changes."
    ),
}
