"""Decouverte locale, bornee et deterministe des packages de skills."""

from __future__ import annotations

import datetime
import json
import os
import re
import stat
import unicodedata
from typing import Iterable, Mapping

from .skill_types import (
    DEFAULT_SKILL_LIMITS,
    DiscoveryReport,
    ImportedSkill,
    RootIssue,
    SkillLimits,
    SkillLoadRecord,
    SkillState,
    _make_imported_skill,
    _make_validated_skill,
    _new_discovery_report,
    _validated_skill_payload,
    canonical_skill_id,
    limits_error,
)
from .validator import (
    Issue,
    _is_reparse_point,
    _read_bytes,
    redact_sensitive_text,
    validate_skill_package,
)


_BLOCKING_CODES = {
    "PATH_UNSAFE",
    "SKILL_DIR",
}
_UNREADABLE_CODES = {
    "READ",
}
_TOO_LARGE_CODES = {
    "TOO_LARGE",
}
def _date_code(today: object) -> str | None:
    if today is None:
        return "TODAY_REQUIRED"
    if type(today) is not datetime.date:
        return "TODAY_INVALID"
    return None


# Decision 6 : en racine importee seulement, minuscules ASCII + tirets. La
# limite documentee de `_is_prose_fragment` traite deja ces fragments comme de
# la prose ; un vrai secret porte chiffres, majuscules, `_`, `+`, `/` ou `=`.
_IMPORTED_NAME_RE = re.compile(r"[a-z]+(?:-[a-z]+)+")


def _safe_public_name(name: str, imported: bool = False) -> str:
    if type(name) is not str:
        return "<invalid>"
    if (redact_sensitive_text(name) != name
            and not (imported and _IMPORTED_NAME_RE.fullmatch(name))):
        return "<redacted>"
    if (not name or len(name) > 255
            or unicodedata.normalize("NFKC", name) != name
            or any(unicodedata.category(char) in {"Cc", "Cf", "Cs"}
                   for char in name)
            or canonical_skill_id(name) is None):
        return "<invalid>"
    return name


def _path_has_reparse_component(path: str) -> bool:
    """Controle tous les parents existants, sans suivre un lien volontairement."""

    try:
        current = os.path.abspath(path)
    except (OSError, ValueError):
        return True
    while True:
        try:
            if os.path.lexists(current) and _is_reparse_point(current):
                return True
        except (OSError, ValueError):
            return True
        parent = os.path.dirname(current)
        if parent == current:
            return False
        current = parent


def _valid_root_path(root: object) -> str | None:
    if type(root) is not str and not isinstance(root, os.PathLike):
        return None
    try:
        value = os.fspath(root)
    except Exception:
        return None
    if type(value) is not str or not value or len(value) > 32_767:
        return None
    if value != value.strip():
        return None
    if "\x00" in value or any(
            unicodedata.category(char) in {"Cc", "Cf", "Cs"}
            for char in value):
        return None
    try:
        if value.startswith(("\\\\", "//", "\\\\?\\")):
            return None
        if not os.path.isabs(value):
            return None
        return os.path.abspath(value)
    except (OSError, ValueError):
        return None


def _real_within(path: str, root: str) -> bool:
    try:
        real_path = os.path.realpath(path)
        real_root = os.path.realpath(root)
        return os.path.commonpath((real_path, real_root)) == real_root
    except (OSError, ValueError):
        return False


def _bounded_codes(codes: Iterable[str], maximum: int) -> tuple[str, ...]:
    ordered = sorted(set(codes))
    if len(ordered) <= maximum:
        return tuple(ordered)
    return tuple(ordered[:maximum - 1] + ["ISSUE_LIMIT"])


def _record_state(codes: tuple[str, ...]) -> SkillState:
    values = set(codes)
    if values & _TOO_LARGE_CODES:
        return SkillState.TOO_LARGE
    if values & _BLOCKING_CODES:
        return SkillState.BLOCKED
    if values & _UNREADABLE_CODES:
        return SkillState.UNREADABLE
    return SkillState.INVALID


def _validated_from_package(package: str, root_index: int, public_name: str,
                            today: datetime.date, limits: SkillLimits):
    package_ref = f"root[{root_index}]/{public_name}"
    missing = []
    for filename, code in (
            ("SKILL.md", "SKILL_MISSING"),
            ("phases.json", "MANIFEST_MISSING")):
        try:
            if not os.path.lexists(os.path.join(package, filename)):
                missing.append(code)
        except (OSError, ValueError):
            missing.append("READ")
    if missing:
        codes = _bounded_codes(missing, limits.max_issues_per_skill)
        return (
            SkillLoadRecord(
                root_index,
                package_ref,
                _record_state(codes),
                error_codes=codes,
            ),
            None,
        )

    validation = validate_skill_package(package, today=today)
    codes = _bounded_codes(
        (issue.code for issue in validation.issues if issue.level == "error"),
        limits.max_issues_per_skill,
    )
    if not validation.valid:
        return (
            SkillLoadRecord(
                root_index,
                package_ref,
                _record_state(codes),
                error_codes=codes,
            ),
            None,
        )

    if (validation.skill_md is None
            or len(validation.skill_md.encode("utf-8"))
            > limits.max_skill_md_bytes):
        return (
            SkillLoadRecord(
                root_index,
                package_ref,
                SkillState.TOO_LARGE,
                error_codes=("TOO_LARGE",),
            ),
            None,
        )
    snapshot, codes = _make_validated_skill(
        validation, package_ref, public_name)
    if codes:
        return (
            SkillLoadRecord(
                root_index,
                package_ref,
                SkillState.INVALID,
                error_codes=codes,
            ),
            None,
        )
    return (
        SkillLoadRecord(
            root_index,
            package_ref,
            SkillState.VALID,
            skill_id=snapshot.skill_id,
        ),
        snapshot,
    )


_FM_KEY_RE = re.compile(
    r"""(?:"(?P<dq>[^"\\]*)"|'(?P<sq>[^']*)'|(?P<plain>[A-Za-z0-9_][\w.-]*))"""
    r"[ \t]*:(?:[ \t]+(?P<value>.*))?")
_FM_BLOCK_RE = re.compile(r"[>|](?:[1-9][+-]?|[+-][1-9]?)?(?:[ \t]+#.*)?")
_FM_NESTED_RE = re.compile(
    r"""[ \t]+(?:-(?:[ \t]|$)|["']?[\w.-]+["']?[ \t]*:(?:[ \t]|$))""")
_FM_ESCAPES = {
    "n": "\n", "t": "\t", "r": "\r", "0": "\0", " ": " ", "/": "/",
    "\\": "\\", '"': '"',
}


def _frontmatter_quoted(text: str) -> str | None:
    """Scalaire YAML entre guillemets, ou None s'il n'est pas ferme."""

    quote = text[0]
    out: list[str] = []
    index = 1
    while index < len(text):
        char = text[index]
        if quote == '"' and char == "\\":
            escape = text[index + 1:index + 2]
            hex_digits = text[index + 2:index + 6]
            if escape == "u" and re.fullmatch(r"[0-9A-Fa-f]{4}", hex_digits):
                out.append(chr(int(hex_digits, 16)))
                index += 6
                continue
            out.append(_FM_ESCAPES.get(escape, escape))
            index += 2
            continue
        if char == quote:
            if quote == "'" and text[index + 1:index + 2] == "'":
                out.append("'")
                index += 2
                continue
            rest = text[index + 1:].strip()
            return "".join(out) if not rest or rest[0] == "#" else None
        out.append(char)
        index += 1
    return None


def _frontmatter_value(head: str, continuation: list[str]) -> str | None:
    lines = [line.strip() for line in continuation]
    if not head or head[0] == "#":
        filled = [line for line in continuation if line.strip()]
        if filled and _FM_NESTED_RE.match(filled[0]):
            return ""  # sequence ou mapping imbrique : pas un scalaire
        return " ".join(line for line in lines if line)
    if _FM_BLOCK_RE.fullmatch(head):
        return "\n".join(lines).strip("\n")
    if head[0] in "\"'":
        return _frontmatter_quoted(" ".join([head, *lines]).rstrip())
    plain = re.split(r"[ \t]#", head, maxsplit=1)[0].rstrip()
    return " ".join([plain, *(line for line in lines if line)])


def _frontmatter_scalars(text: str) -> dict[str, str] | None:
    """Lit `name` et `description` d'un frontmatter YAML courant, en stdlib.

    Tolerant aux formes mesurees : cles nues ou entre guillemets, valeurs
    simples, entre guillemets, blocs `>`/`|` (chomping, indentation), valeur
    vide suivie de lignes indentees, continuation de scalaire simple,
    commentaires `#`. Les autres cles et les structures imbriquees sont
    ignorees. Lineaire, borne par la taille deja lue. None sans frontmatter,
    ou si `name`/`description` est ambigu (doublon, guillemet non ferme).
    """

    lines = text.split("\n")
    if lines[0].rstrip() != "---":
        return None
    for end in range(1, len(lines)):
        if lines[end].rstrip() in ("---", "..."):
            break
    else:
        return None
    body = lines[1:end]
    values: dict[str, str] = {}
    index = 0
    while index < len(body):
        line = body[index].rstrip()
        index += 1
        if not line or line[0] in " \t#":
            continue
        match = _FM_KEY_RE.fullmatch(line)
        if match is None:
            continue
        start = index
        while index < len(body) and (
                not body[index].strip() or body[index][0] in " \t"):
            index += 1
        key = next(group for group in match.group("dq", "sq", "plain")
                   if group is not None)
        if key not in ("name", "description"):
            continue
        value = _frontmatter_value(
            (match.group("value") or "").strip(), body[start:index])
        if key in values or value is None:
            return None
        values[key] = value
    return values


def _imported_from_package(package: str, root_index: int, public_name: str,
                           limits: SkillLimits):
    """Lit seulement `SKILL.md` ; `phases.json` n'est ni exige ni lu."""

    package_ref = f"root[{root_index}]/{public_name}"

    def rejected(codes: Iterable[str]):
        codes = _bounded_codes(codes, limits.max_issues_per_skill)
        return SkillLoadRecord(
            root_index,
            package_ref,
            _record_state(codes),
            skill_id=public_name,
            error_codes=codes,
        ), None

    skill_md = os.path.join(package, "SKILL.md")
    try:
        if not os.path.lexists(skill_md):
            return rejected(("SKILL_MISSING",))
    except (OSError, ValueError):
        return rejected(("READ",))
    issues: list[Issue] = []
    raw = _read_bytes(
        skill_md, issues, "SKILL.md", limits.max_skill_md_bytes, root=package)
    if raw is None:
        return rejected(issue.code for issue in issues)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return rejected(("ENCODING",))
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    front = _frontmatter_scalars(text)
    if (front is None or not front.get("name", "").strip()
            or not front.get("description", "").strip()):
        return rejected(("IMPORT_FRONTMATTER",))
    snapshot, codes = _make_imported_skill(
        package_ref, public_name, front["name"].strip(),
        front["description"], text)
    if codes:
        return rejected(codes)
    return SkillLoadRecord(
        root_index,
        package_ref,
        SkillState.IMPORTED,
        skill_id=snapshot.skill_id,
    ), snapshot


def _imported_payload(snapshot: ImportedSkill) -> dict:
    return {
        name: getattr(snapshot, name)
        for name in ImportedSkill.__dataclass_fields__
    }


def _report(records: tuple[SkillLoadRecord, ...] = (),
            skills=(),
            fatal_codes: tuple[str, ...] = (),
            imported=(),
            imported_roots: frozenset[int] = frozenset(),
            root_issues: tuple[RootIssue, ...] = ()) -> DiscoveryReport:
    return _new_discovery_report(
        records,
        tuple(skills),
        fatal_codes,
        imported=tuple(imported),
        imported_roots=imported_roots,
        root_issues=tuple(root_issues) if imported_roots else None,
    )


def _serialized_size(value: object) -> int:
    return len(json.dumps(
        value,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8"))


def _outputs_fit(records: tuple[SkillLoadRecord, ...],
                 skills: tuple,
                 fatal_codes: tuple[str, ...],
                 maximum: int,
                 imported: tuple = (),
                 root_issues: tuple[RootIssue, ...] | None = None) -> bool:
    report = DiscoveryReport(records, fatal_codes, root_issues)
    public_discovery = report.to_public()
    summaries = [skill.summary() for skill in skills]
    listed = {
        "discovery": public_discovery,
        "skills": summaries,
    }
    if root_issues is not None:
        listed["imported_skills"] = [skill.summary() for skill in imported]
    if _serialized_size(listed) > maximum:
        return False
    discovery_size = _serialized_size(public_discovery)
    get_envelope_overhead = len(b'{"discovery":,"skill":}')
    documents = []
    for skill, summary in zip(skills, summaries):
        document = dict(summary)
        document.update({
            "content": skill.content,
            "validation_level": "STRUCTURALLY_VALIDATED",
        })
        documents.append(document)
    documents.extend(skill.summary() for skill in imported)
    for document in documents:
        if (discovery_size
                + _serialized_size(document)
                + get_envelope_overhead > maximum):
            return False
    return True


def _list_root(root: str, limits: SkillLimits
               ) -> tuple[list[str] | None, str | None]:
    """Noms des enfants directs tries, ou le code d'erreur de la racine."""

    if (_path_has_reparse_component(root)
            or not os.path.isdir(root)):
        return None, "SKILL_ROOT"
    try:
        root_stat = os.stat(root, follow_symlinks=False)
        if not stat.S_ISDIR(root_stat.st_mode):
            return None, "SKILL_ROOT"
        with os.scandir(root) as iterator:
            entries = []
            for index, entry in enumerate(iterator, 1):
                if index > limits.max_entries_per_root:
                    return None, "SKILL_ROOT_LIMIT"
                entries.append(entry.name)
    except (OSError, ValueError):
        return None, "SKILL_DISCOVERY"
    return sorted(entries, key=lambda value: (
        unicodedata.normalize("NFKC", value).casefold(), value)), None


def _scan_root(root: str, root_index: int, entries: list[str],
               imported: bool, today: datetime.date, limits: SkillLimits,
               budget: dict[str, int]):
    """Parcourt les enfants d'une racine en consommant le budget global.

    Rend (records, snapshots, code) ; un code de limite interrompt le
    parcours. Le budget est modifie en place.
    """

    records: list[SkillLoadRecord] = []
    snapshots: list = []
    for entry_name in entries:
        full = os.path.join(root, entry_name)
        try:
            is_directory = os.path.isdir(full)
            exists = os.path.lexists(full)
        except (OSError, ValueError):
            public_name = _safe_public_name(entry_name, imported)
            records.append(SkillLoadRecord(
                root_index,
                f"root[{root_index}]/{public_name}",
                SkillState.UNREADABLE,
                error_codes=("READ",),
            ))
            continue
        if not exists or not is_directory:
            continue

        budget["packages"] += 1
        if budget["packages"] > limits.max_packages:
            return records, snapshots, "SKILL_PACKAGE_LIMIT"
        public_name = _safe_public_name(entry_name, imported)
        package_ref = f"root[{root_index}]/{public_name}"
        if public_name in {"<redacted>", "<invalid>"}:
            records.append(SkillLoadRecord(
                root_index,
                package_ref,
                SkillState.BLOCKED,
                error_codes=("PATH_UNSAFE",),
            ))
            continue
        if (_path_has_reparse_component(full)
                or not _real_within(full, root)):
            records.append(SkillLoadRecord(
                root_index,
                package_ref,
                SkillState.BLOCKED,
                skill_id=public_name if imported else None,
                error_codes=("PATH_UNSAFE",),
            ))
            continue
        if imported:
            record, snapshot = _imported_from_package(
                full, root_index, public_name, limits)
        else:
            record, snapshot = _validated_from_package(
                full, root_index, public_name, today, limits)
        records.append(record)
        if snapshot is not None:
            if budget["count"]:
                budget["bytes"] += 1  # Virgule du tableau JSON canonique.
            budget["bytes"] += _serialized_size(
                _imported_payload(snapshot) if imported
                else _validated_skill_payload(snapshot))
            budget["count"] += 1
            if budget["bytes"] > limits.max_snapshot_bytes:
                return records, [], "SKILL_SNAPSHOT_LIMIT"
            snapshots.append(snapshot)
    return records, snapshots, None


def discover_skills(roots, today: datetime.date | None = None,
                    limits: SkillLimits = DEFAULT_SKILL_LIMITS,
                    *,
                    imported_roots: Iterable[int] = (),
                    excluded_roots: Mapping[int, tuple[str, ...]] | None = None,
                    ) -> DiscoveryReport:
    """Decouvre et valide les enfants directs des racines autorisees.

    Racines strictes : toute erreur de racine est globale et fail-closed. Un
    package individuel invalide reste visible dans ``records`` mais
    n'apparait jamais dans ``skills``.

    Racines importees (``imported_roots``, index dans ``roots``) : seul
    ``SKILL.md`` est lu ; un probleme de racine devient une entree
    ``root_issues``, jamais un code fatal. ``excluded_roots`` (index ->
    codes) declare des racines importees deja exclues par l'appelant ; leur
    index reste reserve. Les racines strictes sont parcourues en premier :
    une racine importee ne peut pas consommer leur budget.
    """

    imported = frozenset(imported_roots)
    excluded = dict(excluded_roots or {})

    def report(records=(), skills=(), fatal_codes=(), snapshots=(),
               issues=()):
        return _report(records, skills, fatal_codes, snapshots, imported,
                       issues)

    date_code = _date_code(today)
    if date_code is not None:
        return report(fatal_codes=(date_code,))
    limit_code = limits_error(limits)
    if limit_code is not None:
        return report(fatal_codes=(limit_code,))
    if type(roots) not in (list, tuple):
        return report(fatal_codes=("SKILL_ROOT",))
    if not roots:
        return report(fatal_codes=("SKILL_ROOT",))
    if len(roots) > limits.max_roots:
        return report(fatal_codes=("SKILL_ROOT_LIMIT",))
    if (any(type(index) is not int or not 0 <= index < len(roots)
            for index in imported)
            or not set(excluded) <= imported
            or any(type(codes) is not tuple or not codes
                   or any(type(code) is not str for code in codes)
                   for codes in excluded.values())):
        return report(fatal_codes=("SKILL_ROOT",))

    root_issues: dict[int, tuple[str, ...]] = dict(excluded)
    normalized_roots: list[str | None] = []
    root_keys: set[str] = set()
    for root_index, root in enumerate(roots):
        if root_index in excluded:
            normalized_roots.append(None)
            continue
        normalized = _valid_root_path(root)
        try:
            key = (None if normalized is None
                   else os.path.normcase(os.path.realpath(normalized)))
        except (OSError, ValueError):
            key = None
        if key is None and root_index in imported:
            root_issues[root_index] = ("SKILL_ROOT",)
            normalized_roots.append(None)
            continue
        if key is None:
            return report(fatal_codes=("SKILL_ROOT",))
        if key in root_keys:
            return report(fatal_codes=("SKILL_ROOT_DUPLICATE",))
        root_keys.add(key)
        normalized_roots.append(normalized)

    records: list[SkillLoadRecord] = []
    skills = []
    imported_skills = []
    fatal_codes: set[str] = set()
    # Crochets du tableau JSON canonique des snapshots.
    budget = {"packages": 0, "bytes": 2, "count": 0}

    for root_index, root in enumerate(normalized_roots):
        if root_index in imported:
            continue
        entries, code = _list_root(root, limits)
        if code is not None:
            fatal_codes.add(code)
            continue
        found, snapshots, code = _scan_root(
            root, root_index, entries, False, today, limits, budget)
        records.extend(found)
        skills.extend(snapshots)
        if code is not None:
            fatal_codes.add(code)
            if code == "SKILL_SNAPSHOT_LIMIT":
                skills = []
            break

    for root_index, root in enumerate(normalized_roots):
        if (root_index not in imported or root is None
                or fatal_codes & {"SKILL_PACKAGE_LIMIT",
                                  "SKILL_SNAPSHOT_LIMIT"}):
            continue
        try:
            entries, code = _list_root(root, limits)
            if code is None:
                attempt = dict(budget)
                found, snapshots, code = _scan_root(
                    root, root_index, entries, True, today, limits, attempt)
        except Exception:
            # Isolation : meme un defaut inattendu reste local a la racine
            # importee, visible dans root_issues, jamais fatal aux autres.
            code = "SKILL_DISCOVERY"
        if code is not None:
            root_issues[root_index] = (code,)
            continue
        budget = attempt
        records.extend(found)
        imported_skills.extend(snapshots)

    by_identity: dict[str, list[int]] = {}
    for index, skill in enumerate(skills):
        by_identity.setdefault(skill.canonical_id, []).append(index)
    duplicate_indexes = {
        index
        for indexes in by_identity.values()
        if len(indexes) > 1
        for index in indexes
    }
    if duplicate_indexes:
        duplicate_refs = {skills[index].package_ref for index in duplicate_indexes}
        fatal_codes.add("SKILL_DUPLICATE")
        records = [
            SkillLoadRecord(
                record.root_index,
                record.relative_path,
                SkillState.DUPLICATE,
                skill_id=record.skill_id,
                error_codes=("SKILL_DUPLICATE",),
            )
            if record.relative_path in duplicate_refs else record
            for record in records
        ]
        skills = [
            skill for index, skill in enumerate(skills)
            if index not in duplicate_indexes
        ]

    # Decision 5 : un importe ne gagne jamais. Egal a un strict, ou a un
    # autre importe : DUPLICATE non fatal, sans premier ni dernier gagnant.
    imported_groups: dict[str, list] = {}
    for skill in imported_skills:
        imported_groups.setdefault(skill.canonical_id, []).append(skill)
    imported_duplicates = {
        skill.package_ref
        for key, group in imported_groups.items()
        if len(group) > 1 or key in by_identity
        for skill in group
    }
    if imported_duplicates:
        records = [
            SkillLoadRecord(
                record.root_index,
                record.relative_path,
                SkillState.DUPLICATE,
                skill_id=record.skill_id,
                error_codes=("SKILL_DUPLICATE",),
            )
            if (record.root_index in imported
                and record.relative_path in imported_duplicates)
            else record
            for record in records
        ]
        imported_skills = [
            skill for skill in imported_skills
            if skill.package_ref not in imported_duplicates
        ]

    records.sort(key=lambda record: (
        record.root_index,
        record.relative_path.casefold(),
        record.relative_path,
        record.state.value,
    ))
    skills.sort(key=lambda skill: (skill.canonical_id, skill.skill_id))
    imported_skills.sort(key=lambda skill: (skill.canonical_id, skill.skill_id))
    ordered_records = tuple(records)
    ordered_codes = tuple(sorted(fatal_codes))
    ordered_skills = () if fatal_codes else tuple(skills)
    ordered_imported = () if fatal_codes else tuple(imported_skills)

    def issues():
        return tuple(
            RootIssue(index, root_issues[index])
            for index in sorted(root_issues))

    def fits(kept_records, kept_imported) -> bool:
        return _outputs_fit(
            kept_records,
            ordered_skills,
            ordered_codes,
            limits.max_result_bytes,
            kept_imported,
            issues() if imported else None,
        )

    if fits(ordered_records, ordered_imported):
        return report(ordered_records, ordered_skills, ordered_codes,
                      ordered_imported, issues())
    if imported:
        # Une racine importee trop volumineuse est exclue, jamais fatale.
        for index in imported:
            root_issues.setdefault(index, ("SKILL_RESULT_LIMIT",))
        kept = tuple(
            record for record in ordered_records
            if record.root_index not in imported)
        if fits(kept, ()):
            return report(kept, ordered_skills, ordered_codes, (), issues())
    return report(fatal_codes=("SKILL_RESULT_LIMIT",), issues=issues())
