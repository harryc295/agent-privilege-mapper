"""Combination rules over tagged tool capabilities. Same table-driven shape
as iam-privesc-mapper's rules.py: a dangerous outcome here isn't any single
tool, it's specific *combinations* a single agent ends up holding.
"""

# (required capability set, rule_id, severity, title, evidence template)
_COMBO_RULES = [
    (
        {"reads_private_data", "exposed_to_untrusted_content", "can_exfiltrate"},
        "lethal-trifecta", "Critical", "Lethal trifecta: private data + untrusted input + exfil channel",
        "This agent can read private data, is exposed to content it didn't write "
        "itself (web pages, documents, other people's messages), and has a channel "
        "to send data out. An injected instruction hidden in that untrusted content "
        "can chain all three: read the secret, then exfiltrate it.",
    ),
    (
        {"can_execute", "can_exfiltrate"},
        "execute-plus-exfiltrate", "Critical", "Code execution + network/communication access",
        "This agent can both run code and reach outside the conversation. If "
        "either capability is ever driven by untrusted input, this is "
        "equivalent to remote code execution with a built-in exfil channel.",
    ),
    (
        {"persistent_write", "exposed_to_untrusted_content"},
        "persistent-write-plus-untrusted", "High", "Persistent storage exposed to untrusted content",
        "This agent can write to storage that outlives the conversation "
        "(files, memory, tickets) and also processes untrusted content. An "
        "injected instruction could get written down and re-surface in a "
        "future session -- the agent equivalent of a stored XSS payload.",
    ),
    (
        {"reads_private_data", "can_exfiltrate"},
        "reads-private-plus-exfiltrate", "Medium", "Private data access + exfil channel, no injection vector yet",
        "This agent can read private data and has a channel to send data out, "
        "but isn't currently exposed to untrusted content. Lower urgency than "
        "the lethal trifecta, but worth knowing about -- adding any "
        "untrusted-content tool later completes the chain.",
    ),
]


def _finding(rule_id, severity, title, tool_labels, evidence):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "tools": ", ".join(sorted(tool_labels)),
        "evidence": evidence,
    }


def detect_combos(tagged: dict) -> list:
    union_caps = set()
    contributors = {cap: [] for cap in
                     ("reads_private_data", "exposed_to_untrusted_content", "can_exfiltrate",
                      "can_execute", "persistent_write")}
    for label, info in tagged.items():
        for cap in info["capabilities"]:
            union_caps.add(cap)
            contributors.setdefault(cap, []).append(label)

    findings = []
    for required, rule_id, severity, title, evidence in _COMBO_RULES:
        if required.issubset(union_caps):
            tool_labels = {t for cap in required for t in contributors.get(cap, [])}
            findings.append(_finding(rule_id, severity, title, tool_labels, evidence))
    return findings


def detect_unclassified(tagged: dict) -> list:
    findings = []
    for label, info in tagged.items():
        if info["guessed"]:
            caps = ", ".join(sorted(info["capabilities"])) or "none detected"
            findings.append(_finding(
                "unclassified-tool", "Low", f"'{label}' capabilities were guessed, not confirmed",
                {label},
                f"Guessed capabilities for '{label}' from its name/description: {caps}. "
                f"Add an explicit \"capabilities\" list on this tool's config entry to confirm.",
            ))
    return findings


def run_detectors(tagged: dict) -> list:
    return detect_combos(tagged) + detect_unclassified(tagged)
