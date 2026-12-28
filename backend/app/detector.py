"""Explainable, non-executing PowerShell risk checks for SentinelPS."""
from dataclasses import asdict, dataclass
import re


@dataclass(frozen=True)
class Finding:
    score: int
    verdict: str
    category: str
    technique: str
    mitre: str
    details: str
    indicators: list[str]


RULES = [
    (re.compile(r"\bvssadmin(?:\.exe)?\b.*(?:\bdelete\s+shadows\b|\bresize\s+shadowstorage\b)|\bwmic\b.*shadowcopy.*delete", re.I), 98, "RECOVERY INHIBITION", "Shadow copy deletion", "T1490", "Potential attempt to inhibit recovery by deleting shadow copies.", "shadow-copy deletion"),
    (re.compile(r"\bwevtutil(?:\.exe)?\b.*\b(cl|clear-log)\b|\bclear-eventlog\b", re.I), 94, "DEFENSE EVASION", "Clear Windows event logs", "T1070.001", "Potential event-log clearing that may remove forensic evidence.", "event-log clearing"),
    (re.compile(r"\bset-mppreference\b.*\bDisableRealtimeMonitoring\s+\$true\b", re.I), 96, "DEFENSE IMPAIRMENT", "Disable or modify security tools", "T1562.001", "Potential attempt to disable Microsoft Defender real-time monitoring; verify administrative intent.", "Defender real-time protection disabled"),
    (re.compile(r"\b(reg(?:\.exe)?\s+add|new-itemproperty|set-itemproperty)\b.*\\software\\microsoft\\windows\\currentversion\\run(?:once)?\b", re.I), 82, "PERSISTENCE", "Registry Run Keys / Startup Folder", "T1547.001", "A command writes to a Windows Run or RunOnce startup key; validate the executable and change authorization.", "Run or RunOnce registry persistence"),
    (re.compile(r"\bschtasks(?:\.exe)?\b.*\/create\b", re.I), 78, "PERSISTENCE", "Scheduled Task", "T1053.005", "Scheduled task creation can establish persistence; inspect the task action, trigger and creator.", "scheduled task creation"),
    (re.compile(r"\bcertutil(?:\.exe)?\b.*\-urlcache\b.*\-f\b", re.I), 82, "REMOTE CONTENT RETRIEVAL", "Ingress tool transfer", "T1105", "Certutil URL cache retrieval can download remote content; inspect the source and resulting file.", "certutil remote file retrieval"),
    (re.compile(r"\b(downloadstring|downloadfile|invoke-webrequest|start-bitstransfer)\b|net\.webclient", re.I), 68, "REMOTE CONTENT RETRIEVAL", "Ingress tool transfer", "T1105", "Remote content retrieval can be legitimate; inspect destination and execution context.", "remote content retrieval"),
    (re.compile(r"-encodedcommand|(?:^|\s)-enc(?:\s|$)|executionpolicy\s+bypass", re.I), 72, "OBFUSCATION / POLICY BYPASS", "Obfuscated files or information", "T1027", "Encoded or policy-bypass arguments merit review but are not proof of malware.", "encoded or bypass argument"),
    (re.compile(r"\b(start-process|invoke-expression|\biex\b)\b", re.I), 60, "DYNAMIC EXECUTION", "Command and scripting interpreter", "T1059.001", "Dynamic execution can hide intent; review the full command chain.", "dynamic execution"),
    (re.compile(r"(?=.*\b(remove-item|del|erase)\b)(?=.*(?:-recurse|\\windows\\|\\system32\\))", re.I | re.S), 75, "DESTRUCTIVE FILE OPERATION", "Potential file deletion", "Review required", "Recursive deletion or deletion of a sensitive path needs investigation.", "recursive or sensitive-path deletion"),
    (re.compile(r"-windowstyle\s+hidden|(?:^|\s)-w\s+hidden", re.I), 60, "SUSPICIOUS EXECUTION", "Hidden PowerShell window", "Review required", "Hidden execution is suspicious in some contexts, but also has legitimate uses.", "hidden window"),
]


def analyze_command(command: str) -> dict:
    """Score text only. Never invokes PowerShell or executes the supplied command."""
    text = (command or "").strip()
    if not text:
        return asdict(Finding(0, "BENIGN", "EMPTY INPUT", "No command supplied", "—", "No command text was supplied for analysis.", []))
    matches = [rule for rule in RULES if rule[0].search(text)]
    if not matches:
        return asdict(Finding(5, "BENIGN", "LOW-RISK / UNMATCHED", "No mapped technique", "—", "No configured rule matched. This is not proof that the command is safe.", []))
    strongest = max(matches, key=lambda item: item[1])
    indicators = list(dict.fromkeys(item[6] for item in matches))
    score = max(item[1] for item in matches)
    verdict = "CRITICAL" if score >= 90 else "HIGH" if score >= 60 else "BENIGN"
    details = " ".join(dict.fromkeys(item[5] for item in matches))
    return asdict(Finding(score, verdict, strongest[2], strongest[3], strongest[4], details, indicators))
