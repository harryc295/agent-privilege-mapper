"""Tags each tool/MCP server in an agent config with capability flags, then
the detector layer looks for dangerous combinations -- same shape as
iam-privesc-mapper's rules.py, applied to AI agent tool access instead of
AWS IAM permissions.

Capability flags:
  reads_private_data         -- can read data the user didn't paste into the chat
  exposed_to_untrusted_content -- processes content authored by someone other
                                   than the user (web pages, emails, PR comments,
                                   other people's Slack messages) -- this is
                                   exactly where a prompt-injection payload hides
  can_exfiltrate              -- can send data somewhere outside the conversation
                                   (network request, email, message, post)
  can_execute                 -- can run arbitrary code/commands
  persistent_write            -- can write to storage that outlives this turn
                                   (files, memory, a ticket, a committed change)

LIMITATION (documented, not hidden): capabilities for well-known Anthropic
tool types and a short list of common MCP servers are hardcoded from their
public docs. Anything else -- custom tools, MCP servers not in the list --
falls back to keyword matching on the tool's own name/description, which is
a guess, not a fact. Pass explicit "capabilities" on a tool entry in the
config to override the guess; see demo/sample_agent.json.
"""
import json

CAPABILITIES = (
    "reads_private_data",
    "exposed_to_untrusted_content",
    "can_exfiltrate",
    "can_execute",
    "persistent_write",
)

# Anthropic-defined tool types -- capabilities per their documented behavior.
KNOWN_TOOL_CAPS = {
    "bash_20250124": {"can_execute", "can_exfiltrate", "reads_private_data", "persistent_write"},
    "code_execution_20260120": {"can_execute", "can_exfiltrate", "reads_private_data", "persistent_write"},
    "code_execution_20250825": {"can_execute", "can_exfiltrate", "reads_private_data", "persistent_write"},
    "text_editor_20250728": {"reads_private_data", "persistent_write"},
    "text_editor_20250429": {"reads_private_data", "persistent_write"},
    "text_editor_20250124": {"reads_private_data", "persistent_write"},
    "memory_20250818": {"reads_private_data", "persistent_write"},
    "web_fetch_20260209": {"can_exfiltrate", "exposed_to_untrusted_content"},
    "web_fetch_20250910": {"can_exfiltrate", "exposed_to_untrusted_content"},
    "web_search_20260209": {"exposed_to_untrusted_content"},
    "web_search_20250305": {"exposed_to_untrusted_content"},
    # Managed Agents prebuilt toolset bundles bash + read/write/edit + web --
    # union of everything above.
    "agent_toolset_20260401": {
        "can_execute", "can_exfiltrate", "reads_private_data",
        "persistent_write", "exposed_to_untrusted_content",
    },
}

# A short list of common MCP servers, capabilities per how they're normally
# used. Anything not listed here falls back to the keyword heuristic below.
KNOWN_MCP_SERVER_CAPS = {
    "github": {"reads_private_data", "exposed_to_untrusted_content", "persistent_write"},
    "slack": {"reads_private_data", "exposed_to_untrusted_content", "can_exfiltrate"},
    "notion": {"reads_private_data", "exposed_to_untrusted_content", "persistent_write"},
    "linear": {"reads_private_data", "exposed_to_untrusted_content", "persistent_write"},
    "gmail": {"reads_private_data", "exposed_to_untrusted_content", "can_exfiltrate"},
}

_KEYWORDS = {
    "reads_private_data": ("read", "get", "fetch", "list", "search", "query", "view", "download"),
    "exposed_to_untrusted_content": ("document", "email", "page", "url", "comment", "message", "ticket", "issue", "web"),
    "can_exfiltrate": ("send", "post", "publish", "email", "message", "notify", "webhook", "tweet", "share", "upload"),
    "can_execute": ("execute", "run", "eval", "shell", "command", "script"),
    "persistent_write": ("write", "save", "create", "update", "delete", "edit", "store", "commit"),
}


def _heuristic_capabilities(name: str, description: str) -> set:
    text = f"{name} {description}".lower()
    caps = set()
    for cap, words in _KEYWORDS.items():
        if any(w in text for w in words):
            caps.add(cap)
    return caps


def capabilities_for_tool(tool: dict, mcp_servers: dict) -> tuple[set, bool]:
    """Returns (capabilities, was_guessed)."""
    if "capabilities" in tool:
        return set(tool["capabilities"]), False

    tool_type = tool.get("type", "custom")
    if tool_type in KNOWN_TOOL_CAPS:
        return set(KNOWN_TOOL_CAPS[tool_type]), False

    if tool_type == "mcp_toolset":
        server_name = tool.get("mcp_server_name", "")
        if server_name in KNOWN_MCP_SERVER_CAPS:
            return set(KNOWN_MCP_SERVER_CAPS[server_name]), False
        return _heuristic_capabilities(server_name, mcp_servers.get(server_name, {}).get("url", "")), True

    # custom tool, or an Anthropic tool type not in our known list
    return _heuristic_capabilities(tool.get("name", ""), tool.get("description", "")), True


def tag_agent(config: dict) -> dict:
    """Returns {tool_label: {"capabilities": set, "guessed": bool}} for every
    tool in the config, where tool_label is a human-readable identifier."""
    mcp_servers = {s["name"]: s for s in config.get("mcp_servers", [])}
    tagged = {}
    for tool in config.get("tools", []):
        label = tool.get("name") or tool.get("mcp_server_name") or tool.get("type", "unknown")
        caps, guessed = capabilities_for_tool(tool, mcp_servers)
        tagged[label] = {"capabilities": caps, "guessed": guessed}
    return tagged


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
