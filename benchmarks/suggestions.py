"""Mesure les suggestions via le serveur stdio. Les résultats restent sur stdout."""

import argparse
import hashlib
import json
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent



def synthetic_config(folder):
    root = folder / "catalogue"
    fixture = json.loads((HERE / "suggestions-demo.json").read_bytes())
    for name, description in fixture["catalogue"].items():
        package = root / name
        package.mkdir(parents=True)
        (package / "SKILL.md").write_text(
            f"---\nname: {name}\ndescription: {description}\n---\n\n# Demo\n",
            encoding="utf-8")
    config = folder / "catalogue.json"
    config.write_text(json.dumps({"config_version": "1.0", "roots": [
        {"id": "demo", "path": str(root), "trust": "imported"}]}), encoding="utf-8")
    return config


def call(config, root_ids, cwd, tool, today, **args):
    messages = [
        {"id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "suggestions-benchmark", "version": "1"}}},
        {"method": "notifications/initialized", "params": {}},
        {"id": 2, "method": "tools/call", "params": {"name": "phases_agents_" + tool,
         "arguments": dict(today=today, root_ids=root_ids, **args)}},
    ]
    feed = "".join(json.dumps(dict(jsonrpc="2.0", **msg)) + "\n" for msg in messages)
    start = time.perf_counter_ns()
    proc = subprocess.run([sys.executable, "-B", "-m", "phases_agents.server", "--skills-config", str(config)],
                          input=feed.encode(), capture_output=True, check=True,
                          timeout=90, cwd=cwd)
    elapsed = (time.perf_counter_ns() - start) / 1e6
    hello, response = map(json.loads, proc.stdout.splitlines())
    if hello["result"]["serverInfo"]["name"] != "phases-agents":
        raise ValueError("Serveur inattendu")
    result = response["result"]
    payload = json.loads(result["content"][0]["text"])
    if result["isError"] or payload.get("discovery", {}).get("root_issues"):
        raise ValueError("Catalogue ou appel invalide")
    return payload, elapsed


def summarize(rows):
    ranks = [r["rang"] for r in rows if r["rang"]]
    return {"n": len(rows), "premier": ranks.count(1),
            "top3": sum(n <= 3 for n in ranks), "top10": len(ranks),
            "premier_faux": sum(r["nombre"] > 0 and r["rang"] != 1 for r in rows),
            "propositions_fausses": sum(r["faux"] for r in rows),
            "silences": sum(r["nombre"] == 0 for r in rows),
            "mediane_ms": round(statistics.median(r["ms"] for r in rows), 1)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", nargs="?", type=Path, default=HERE / "suggestions-demo.json")
    parser.add_argument("--config", type=Path, help="Configuration locale des racines")
    parser.add_argument("--index-demo", action="store_true", help="Construire l’index fictif")
    parser.add_argument("--serie", help="Mesurer seulement cette série")
    parser.add_argument("--today", type=date.fromisoformat, default=date.today())
    args = parser.parse_args()
    raw = args.corpus.read_bytes()
    cases = json.loads(raw)["demandes"]
    if args.serie:
        cases = [case for case in cases if case["serie"] == args.serie]
    if not cases or len({c["id"] for c in cases}) != len(cases):
        parser.error("Série vide ou identifiants dupliqués")
    rows = []
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        target = folder / "target"
        target.mkdir()
        config = args.config.resolve(strict=True) if args.config else synthetic_config(folder)
        if args.index_demo:
            if args.config:
                parser.error("--index-demo utilise seulement le catalogue fictif")
            subprocess.run([sys.executable, "-B", "-m", "phases_agents.build_suggestion_index",
                            str(config), "--today", args.today.isoformat()],
                           stdout=subprocess.DEVNULL, check=True)
        roots = [r["id"] for r in json.loads(config.read_bytes())["roots"]]
        today = args.today.isoformat()
        inventory, _ = call(config, roots, target, "list_skills", today)
        ids = sorted(r["skill_id"] for key in ("skills", "imported_skills")
                     for r in inventory.get(key, []))
        for case in cases:
            accepted = case["acceptes"]
            if not isinstance(accepted, list) or not all(isinstance(s, str) for s in accepted):
                parser.error("acceptes doit être une liste de noms")
            payload, ms = call(config, roots, target, "plan", today,
                               target=str(target), task=case["texte"])
            names = [s["skill_id"] for s in payload["plan"]["skills_suggested"]]
            rank = next((i for i, name in enumerate(names, 1) if name in accepted), None)
            rows.append(dict(id=case["id"], serie=case["serie"], rang=rank, nombre=len(names),
                             faux=sum(n not in accepted for n in names), ms=round(ms, 2)))
    print(json.dumps({"corpus_sha256": hashlib.sha256(raw).hexdigest(),
                      "catalogue": len(ids), "catalogue_sha256": hashlib.sha256(
                          json.dumps(ids).encode()).hexdigest(), "today": today,
                      "series": {s: summarize([r for r in rows if r["serie"] == s])
                                 for s in sorted({r["serie"] for r in rows})},
                      "demandes": rows}, indent=2))


if __name__ == "__main__":
    main()
