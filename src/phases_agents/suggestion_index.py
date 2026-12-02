"""Format local et lecture bornée des exemples. Le serveur lit uniquement."""

import hashlib
import json
import os
import re
from dataclasses import fields
from pathlib import Path

from .task_relevance import valid_task
from .validator import _no_dup_object, _read_bytes

MAX_BYTES = 2 * 1024 * 1024


def index_path(config):
    return Path(config).with_name(Path(config).name + ".examples.local.json")


def fingerprint(skill):
    """Empreinte du snapshot servi, y compris contenu et provenance logique."""
    values = [getattr(skill, field.name) for field in fields(skill)]
    return hashlib.sha256(json.dumps(values, ensure_ascii=False,
                                     separators=(",", ":")).encode()).hexdigest()


def read_index(path):
    if not os.path.lexists(path):
        return {}
    raw = _read_bytes(str(path), [], "index", MAX_BYTES, root=str(path.parent))
    if raw is None:
        raise ValueError("Index illisible ou trop grand")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_object)
    if (not isinstance(data, dict) or set(data) != {"version", "skills"}
            or type(data["version"]) is not int or data["version"] != 1
            or not isinstance(data["skills"], dict)):
        raise ValueError("Format d'index invalide")
    result = {}
    for name, entry in data["skills"].items():
        if (not isinstance(entry, dict) or set(entry) != {"sha256", "phrases"}
                or not isinstance(entry["sha256"], str)
                or not re.fullmatch("[0-9a-f]{64}", entry["sha256"])
                or not isinstance(entry["phrases"], list)
                or not 1 <= len(entry["phrases"]) <= 8
                or not all(valid_task(p) and len(p) <= 256 for p in entry["phrases"])):
            raise ValueError("Entrée d'index invalide")
        result[name] = (entry["sha256"], tuple(entry["phrases"]))
    return result
