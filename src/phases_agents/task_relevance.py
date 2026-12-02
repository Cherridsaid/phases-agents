"""Pertinence lexicale d'une tache pour la selection de skills.

Pur, deterministe et entier : aucun modele, aucun flottant, aucun score
semantique. Le score d'un skill est la somme, sur les termes distincts de la
tache, du meilleur poids du champ ou chaque terme apparait.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any


MAX_TASK_CHARS = 2_000
MAX_TASK_TERMS = 64
MAX_SUGGESTED_SKILLS = 10
WEIGHT_SKILL_ID = 3
WEIGHT_TITLE = 2
WEIGHT_DOMAIN = 2
WEIGHT_DESCRIPTION = 1

_TOKEN_RE = re.compile(r"[^\W_]+")
# Marqueur du masquage des sorties : ses mots ne sont pas ceux du skill.
_MASK_MARKER = "<contenu-sensible-masque>"
_ALLOWED_CONTROLS = frozenset("\t\n\r")
# Forme normalisee (sans accent, casefold). Testee avant le repli du pluriel.
STOP_WORDS = frozenset((
    "le", "la", "les", "un", "une", "des", "du", "de", "et", "ou", "en",
    "dans", "pour", "par", "sur", "avec", "sans", "au", "aux", "ce", "cet",
    "cette", "ces", "mon", "ma", "mes", "son", "sa", "ses", "qui", "que",
    "quoi", "est", "sont", "je", "tu", "il", "elle", "nous", "vous", "ils",
    "elles",
    "the", "an", "of", "to", "in", "on", "for", "with", "and", "or", "is",
    "are", "be", "by", "at", "from", "as", "it", "this", "that", "my",
    "your", "into",
))


@dataclass(frozen=True, slots=True)
class Relevance:
    score: int
    matched_terms: tuple[str, ...]

    def to_public(self) -> dict[str, Any]:
        return {
            "matched_terms": list(self.matched_terms),
            "score": self.score,
        }


def valid_task(value: object) -> bool:
    """1 a 2 000 caracteres, un non-blanc, ni Cf ni Cs, Cc hors tab/LF/CR."""

    return (
        type(value) is str
        and 0 < len(value) <= MAX_TASK_CHARS
        and bool(value.strip())
        and not any(
            unicodedata.category(char) in {"Cf", "Cs"}
            or (unicodedata.category(char) == "Cc"
                and char not in _ALLOWED_CONTROLS)
            for char in value
        )
    )


def words(text: str) -> list[str]:
    """Jetons normalisés, dans leur ordre d’apparition."""

    folded = "".join(
        char for char in unicodedata.normalize("NFKD", text)
        if unicodedata.category(char) != "Mn"
    ).casefold()
    return _TOKEN_RE.findall(folded)


def fold_token(token: str) -> str:
    if len(token) < 2 or token in STOP_WORDS:
        return ""
    return token[:-1] if len(token) >= 4 and token.endswith("s") else token


def _terms(text: str) -> list[str]:
    return list(dict.fromkeys(t for token in words(text) if (t := fold_token(token))))


def task_terms(task: str) -> tuple[str, ...]:
    return tuple(_terms(task)[:MAX_TASK_TERMS])


def skill_relevance(terms: tuple[str, ...], *, skill_id: str,
                    description: str, title: str = "",
                    domain: str = "") -> Relevance:
    """Un importe n'a ni titre ni domaine : seuls skill_id et description."""

    weights: dict[str, int] = {}
    for text, weight in (
            (skill_id, WEIGHT_SKILL_ID),
            (title, WEIGHT_TITLE),
            (domain, WEIGHT_DOMAIN),
            (description, WEIGHT_DESCRIPTION)):
        for term in _terms(text.replace(_MASK_MARKER, " ")):
            weights[term] = max(weight, weights.get(term, 0))
    matched = tuple(sorted({term for term in terms if term in weights}))
    return Relevance(sum(weights[term] for term in matched), matched)


def valid_suggestion_limit(value, task):
    return type(value) is int and (value == 10 or (value == 20 and task is not None))


def rank_suggestions(candidates, limit=MAX_SUGGESTED_SKILLS):
    """Candidats `(cle canonique, skill_id, ..., Relevance)` en dernier.

    Garde les scores > 0, trie par (-score, cle, skill_id), puis borne la liste.
    """

    return tuple(sorted(
        (item for item in candidates if item[-1].score > 0),
        key=lambda item: (-item[-1].score, item[0], item[1]),
    )[:limit])
