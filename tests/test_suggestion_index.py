import json
from datetime import date

import pytest

from phases_agents import server
from benchmarks.suggestions import synthetic_config
from phases_agents.build_suggestion_index import build
from phases_agents.skill_runtime import load_skill_runtime_config
from phases_agents.suggestion_index import index_path, read_index

DAY = date(2026, 1, 1)


def test_wide_mcp_reply_contains_only_classification_data(tmp_path):
    config = synthetic_config(tmp_path)
    runtime = load_skill_runtime_config(config).runtime
    args = dict(root_ids=["demo"], target=str(tmp_path), today=DAY.isoformat(),
                task="Measure backup size", suggestion_limit=20, include_discovery=False)
    result = server.handle_message({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "phases_agents_plan", "arguments": args}}, runtime)["result"]
    assert not result["isError"]
    packet = json.loads(result["content"][0]["text"])
    rows = packet["plan"]["skills_suggested"]
    candidates = packet["skill_choice"]["candidates"]
    assert [r["skill_id"] for r in candidates] == [r["skill_id"] for r in rows]
    assert candidates[0]["skill_id"] == "atlas-storage"
    assert all(set(r) == {"skill_id", "description"} for r in candidates)
    assert not packet["plan"]["selected_skills"]


def plan(config, target, version, task=None):
    built = load_skill_runtime_config(config)
    assert built.ok
    args = dict(root_ids=["demo"], target=str(target), today=DAY.isoformat(),
                plan_version=version)
    if task:
        args["task"] = task
    response = server.handle_message({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "phases_agents_plan", "arguments": args}}, built.runtime)
    assert not response["result"]["isError"]
    return json.loads(response["result"]["content"][0]["text"])["plan"]


@pytest.mark.parametrize("version", ["1.0", "B3"])
def test_index_changes_only_suggestions_and_ignores_stale_phrases(tmp_path, version):
    config = synthetic_config(tmp_path)
    target = tmp_path / "empty"
    target.mkdir()
    task = "lanterne ambrée"
    plain = plan(config, target, version)
    original = plan(config, target, version, task)
    assert original["skills_suggested"] == []
    assert build(config, DAY) == 6
    path = index_path(config)
    data = json.loads(path.read_bytes())
    data["skills"]["atlas-copy"]["phrases"] = ["Une lanterne ambrée pour le texte"]
    path.write_text(json.dumps(data), encoding="utf-8")
    before = path.read_bytes()
    assert build(config, DAY) == 6 and path.read_bytes() == before
    assert plain == plan(config, target, version)
    indexed = plan(config, target, version, task)
    assert [r["skill_id"] for r in indexed.pop("skills_suggested")] == ["atlas-copy"]
    original.pop("skills_suggested")
    assert indexed == original
    assert plan(config, target, version, "lanterne")["skills_suggested"] == []

    pkg = tmp_path / "catalogue" / "atlas-copy" / "SKILL.md"
    pkg.write_bytes(pkg.read_bytes() + b"\nChanged body.\n")
    assert plan(config, target, version, task)["skills_suggested"] == []
    assert build(config, DAY) == 6
    assert read_index(path)["atlas-copy"][0] != data["skills"]["atlas-copy"]["sha256"]
    assert read_index(path)["atlas-search"][0] == data["skills"]["atlas-search"]["sha256"]
    pkg.unlink()
    assert build(config, DAY) == 5
    assert "atlas-copy" not in read_index(path)


def test_damaged_sidecar_is_preserved_and_reported(tmp_path):
    config = synthetic_config(tmp_path)
    path = index_path(config)
    path.write_bytes(b'{"version":1,"skills":{},"skills":{}}')
    assert load_skill_runtime_config(config).codes == ("SKILL_EXAMPLES_INVALID",)
    with pytest.raises(ValueError):
        build(config, DAY)
    assert path.read_bytes() == b'{"version":1,"skills":{},"skills":{}}'


def test_identical_examples_cannot_distinguish_skills(tmp_path):
    config = synthetic_config(tmp_path)
    build(config, DAY)
    path = index_path(config)
    data = json.loads(path.read_bytes())
    for name in ("atlas-copy", "atlas-search"):
        data["skills"][name]["phrases"] = ["Une lanterne ambrée"]
    path.write_text(json.dumps(data), encoding="utf-8")
    target = tmp_path / "empty"
    target.mkdir()
    assert plan(config, target, "B3", "lanterne ambrée")["skills_suggested"] == []
