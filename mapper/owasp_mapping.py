"""Maps findings to the OWASP Top 10 for LLM Applications.

Honest caveat, same as the rest of this trilogy's compliance mappings: OWASP
revises and renumbers this list between versions, and only two categories
are stable and well-known enough across versions to cite with confidence --
LLM01 Prompt Injection and LLM06 Excessive Agency. Everything else maps to
a named theme without a specific number, with a note to verify against
whichever OWASP LLM Top 10 revision you're actually citing before using
this anywhere client-facing.
"""

_GENERIC_DATA_HANDLING = {
    "owasp_llm": ["OWASP LLM Top 10 -- sensitive data / output handling category"],
    "note": "Stable across versions as a theme; verify the exact LLM0x number "
            "against the OWASP LLM Top 10 revision you're citing.",
}

CONTROL_MAP = {
    "lethal-trifecta": {
        "owasp_llm": ["LLM01:2025 -- Prompt Injection"],
        "note": "The textbook chain: untrusted content the agent processes contains "
                "instructions, and the agent already has both the access and the "
                "exit channel needed to act on them.",
    },
    "execute-plus-exfiltrate": {
        "owasp_llm": ["LLM06:2025 -- Excessive Agency"],
        "note": "Direct match -- code execution plus network/communication access "
                "in one agent is the definition of excessive agency if either tool "
                "is ever driven by untrusted input.",
    },
    "persistent-write-plus-untrusted": {
        "owasp_llm": ["LLM01:2025 -- Prompt Injection (persistent variant)"],
        "note": "Memory/file/ticket-poisoning: an injected instruction that gets "
                "written to durable storage outlives the conversation that planted it.",
    },
    "reads-private-plus-exfiltrate": _GENERIC_DATA_HANDLING,
    "unclassified-tool": {
        "owasp_llm": [],
        "note": "Not an OWASP finding -- a tooling caveat. This tool's capabilities "
                "were guessed from its name/description, not confirmed. Add an "
                "explicit 'capabilities' list to the tool's config entry to resolve.",
    },
}


def owasp_for(rule_id: str) -> dict:
    return CONTROL_MAP.get(rule_id, _GENERIC_DATA_HANDLING)
