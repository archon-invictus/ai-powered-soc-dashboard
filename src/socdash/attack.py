"""Map alert text to MITRE ATT&CK techniques.

A SOC analyst triages by tactic. Mapping every alert to a technique is what turns
a flat list of signatures into something you can reason about — "four alerts, but
three are Discovery and one is Exfiltration" is a different conversation from
"four alerts".

Matching is keyword-based and deliberately conservative: an unmapped alert is
better than a confidently wrong technique.
"""

from __future__ import annotations

import re

from socdash.models import Technique

__all__ = ["TECHNIQUES", "map_technique", "technique_by_id"]

TECHNIQUES: tuple[Technique, ...] = (
    Technique("T1110", "Brute Force", "Credential Access"),
    Technique("T1078", "Valid Accounts", "Defense Evasion"),
    Technique("T1046", "Network Service Discovery", "Discovery"),
    Technique("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration"),
    Technique("T1071", "Application Layer Protocol", "Command and Control"),
    Technique("T1071.004", "DNS", "Command and Control"),
    Technique("T1566", "Phishing", "Initial Access"),
    Technique("T1059", "Command and Scripting Interpreter", "Execution"),
    Technique("T1021", "Remote Services", "Lateral Movement"),
    Technique("T1486", "Data Encrypted for Impact", "Impact"),
    Technique("T1498", "Network Denial of Service", "Impact"),
    Technique("T1548", "Abuse Elevation Control Mechanism", "Privilege Escalation"),
    Technique("T1055", "Process Injection", "Defense Evasion"),
)

_BY_ID = {technique.id: technique for technique in TECHNIQUES}

# Ordered: the first match wins, so more specific phrases come first.
_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("dns tunnel", "dns exfil", "tunneling over dns"), "T1071.004"),
    (("ransom", "encrypted for impact", "file encrypted"), "T1486"),
    (("brute", "failed login", "auth failure", "password spray", "credential stuff"), "T1110"),
    (("port scan", "service discovery", "port sweep", "network scan"), "T1046"),
    (("beacon", "command and control", "c2", "callback"), "T1071"),
    (("exfil", "data transfer out", "large upload", "data staging"), "T1048"),
    (("phish", "spearphish", "malicious attachment"), "T1566"),
    (("powershell", "cmd.exe", "bash -c", "script interpreter", "wmic"), "T1059"),
    (("psexec", "smb lateral", "remote service", "rdp lateral", "lateral movement"), "T1021"),
    (("denial of service", "flood", "syn flood", "dos "), "T1498"),
    (("sudo", "setuid", "uac bypass", "privilege escal"), "T1548"),
    (("process injection", "dll injection", "shellcode"), "T1055"),
    (("valid account", "impossible travel", "successful login after"), "T1078"),
)


def map_technique(event_type: str, signature: str = "") -> Technique | None:
    """Return the best-matching technique, or None if nothing matches.

    Underscores and hyphens become spaces before matching. Without that,
    ``port_scan`` never matches the keyword ``port scan`` — and the most common
    event types in a SOC feed are exactly the underscore-separated ones.
    """
    haystack = re.sub(r"[_\-/]+", " ", f"{event_type} {signature}").lower()
    for keywords, technique_id in _RULES:
        if any(keyword in haystack for keyword in keywords):
            return _BY_ID[technique_id]
    return None


def technique_by_id(technique_id: str) -> Technique | None:
    return _BY_ID.get(technique_id)
