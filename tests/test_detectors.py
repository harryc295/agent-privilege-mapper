"""Run with: python -m pytest"""
from mapper.detectors import run_detectors
from mapper.loader import tag_agent


def _tool(name, type_="custom", description="", capabilities=None, **extra):
    t = {"type": type_, "name": name, "description": description}
    if capabilities is not None:
        t["capabilities"] = capabilities
    t.update(extra)
    return t


def test_lethal_trifecta_fires_when_all_three_present():
    config = {
        "tools": [
            _tool("read_secrets", capabilities=["reads_private_data"]),
            {"type": "web_fetch_20260209", "name": "web_fetch"},
            _tool("send_email", capabilities=["can_exfiltrate"]),
        ]
    }
    findings = run_detectors(tag_agent(config))
    rule_ids = {f["rule_id"] for f in findings}
    assert "lethal-trifecta" in rule_ids


def test_lethal_trifecta_does_not_fire_with_only_two_capabilities():
    config = {
        "tools": [
            _tool("read_secrets", capabilities=["reads_private_data"]),
            _tool("send_email", capabilities=["can_exfiltrate"]),
        ]
    }
    findings = run_detectors(tag_agent(config))
    rule_ids = {f["rule_id"] for f in findings}
    assert "lethal-trifecta" not in rule_ids
    assert "reads-private-plus-exfiltrate" in rule_ids


def test_execute_plus_exfiltrate():
    config = {
        "tools": [
            {"type": "bash_20250124", "name": "bash"},
        ]
    }
    # bash alone has both can_execute and can_exfiltrate per KNOWN_TOOL_CAPS
    findings = run_detectors(tag_agent(config))
    rule_ids = {f["rule_id"] for f in findings}
    assert "execute-plus-exfiltrate" in rule_ids


def test_explicit_capabilities_override_heuristic():
    config = {"tools": [_tool("mystery_tool", description="does something", capabilities=[])]}
    tagged = tag_agent(config)
    assert tagged["mystery_tool"]["capabilities"] == set()
    assert tagged["mystery_tool"]["guessed"] is False


def test_known_tool_type_is_not_guessed():
    config = {"tools": [{"type": "bash_20250124", "name": "bash"}]}
    tagged = tag_agent(config)
    assert tagged["bash"]["guessed"] is False


def test_unknown_custom_tool_is_guessed_and_flagged():
    config = {"tools": [_tool("do_thing", description="performs an action")]}
    tagged = tag_agent(config)
    assert tagged["do_thing"]["guessed"] is True
    findings = run_detectors(tagged)
    rule_ids = {f["rule_id"] for f in findings}
    assert "unclassified-tool" in rule_ids


def test_known_mcp_server_capabilities():
    config = {
        "tools": [{"type": "mcp_toolset", "mcp_server_name": "github"}],
        "mcp_servers": [{"type": "url", "name": "github", "url": "https://example.com/mcp"}],
    }
    tagged = tag_agent(config)
    assert tagged["github"]["guessed"] is False
    assert "reads_private_data" in tagged["github"]["capabilities"]


def test_no_findings_for_a_clean_agent():
    config = {
        "tools": [
            _tool("get_current_date", description="Returns today's date", capabilities=[]),
        ]
    }
    assert run_detectors(tag_agent(config)) == []
