"""Vocabulaire de recherche des suggestions, indépendant des étapes du plan."""

from collections import Counter

from .suggestion_index import fingerprint
from .suggestion_vocabulary import GROUPS
from .task_relevance import (MAX_TASK_TERMS, Relevance, _MASK_MARKER, fold_token, words,
                            rank_suggestions)


def stem(term):
    # Repli conservateur. Les autres dérivés figurent explicitement dans la table.
    if len(term) > 5 and term.endswith("es"):
        return term[:-1]
    if len(term) > 4 and term.endswith("e"):
        return term[:-1]
    return term


def vocabulary():
    aliases, phrases = {}, {}
    for group in GROUPS:
        label, *others = group.split(" | ")
        for alias in (label, *others):
            tokens = tuple(words(alias))
            if len(tokens) == 1:
                aliases[stem(fold_token(tokens[0]))] = label
            else:
                phrases.setdefault(tokens[0], []).append((tokens, label))
    return aliases, phrases


ALIASES, PHRASES = vocabulary()

# Porteurs de demande, sans sujet technique. Les expressions composées
# continuent à voir tous les mots, y compris les négations.
FILLER = frozenset("""
    ai un peux peut pourrais pourrait voudrai voudrait veux veut besoin aimerai
    aimerais faire fait faut aider aide moi toi on me se pas plus très trop bien
    comme comment quel quelle tout tous toute encore quand chaque aussi entre
    please can could would want need help make give check look into should
""".split())
GENERIC = frozenset(("audit", "review", "skill"))



def features(text, *, query=False):
    tokens = words(text.replace(_MASK_MARKER, " "))
    # La limite s'applique aussi aux expressions composées.
    terms = {}
    concepts = set()
    for pos, token in enumerate(tokens):
        term = fold_token(token)
        if term and term not in FILLER:
            if query and term not in terms and len(terms) >= MAX_TASK_TERMS:
                tokens = tokens[:pos]
                break
            root = stem(term)
            terms[term] = ALIASES.get(root, root)
    for pos, token in enumerate(tokens):
        for phrase, label in PHRASES.get(token, ()):
            if tuple(tokens[pos:pos + len(phrase)]) == phrase:
                concepts.add(label)
    return terms, concepts | set(terms.values())


def field_matches(query, fields):
    literals, concepts = query
    exact, related = {}, {}
    for text, weight in fields:
        terms, labels = features(text)
        for word in literals.keys() & terms.keys():
            key = literals[word]
            exact[key] = max((weight, word), exact.get(key, (0, "")))
        for key in concepts & labels:
            related[key] = max((weight, key), related.get(key, (0, "")))
    # Un mot littéral garde son poids même si sa traduction figure dans le nom.
    related.update(exact)
    return related


def matches(query, skill, phrases):
    base = field_matches(query, ((skill.skill_id, 3), (getattr(skill, "title", ""), 2),
                                 (getattr(skill, "domain", ""), 2), (skill.description, 1)))
    # Deux indices dans la même phrase. Un mot isolé comme « page »
    # présent dans plusieurs exemples ne constitue pas un nouvel indice.
    best = {}
    for phrase in phrases:
        found = field_matches(query, ((phrase, 2),))
        found.pop("use", None)
        found.pop("utiliser", None)
        if len(found) >= 2 and len(found) > len(best):
            best = found
    for key, evidence in best.items():
        base.setdefault(key, evidence)
    return base

def suggestions(task, documents, examples=None, *, limit=10):
    query = features(task, query=True)
    indexed = {}
    if examples:
        for skill, _ in documents:
            entry = examples.get(skill.skill_id)
            if entry and entry[0] == fingerprint(skill):
                indexed[skill.skill_id] = entry[1]
    # Une phrase recopiée pour plusieurs skills ne les distingue pas.
    counts = Counter(phrase for phrases in indexed.values() for phrase in set(phrases))
    rows = []
    for skill, level in documents:
        phrases = (p for p in indexed.get(skill.skill_id, ()) if counts[p] == 1)
        rows.append((skill, level, matches(query, skill, phrases)))
    frequency = Counter(key for _, _, found in rows for key in found)
    # Seize pseudo-documents limitent les écarts sur les petits catalogues.
    # Le logarithme entier évite les écarts d'arrondi selon la plateforme.
    rarity = {key: (1 if key in GENERIC else
                    ((len(rows) + 16) // (count + 16)).bit_length())
              for key, count in frequency.items()}
    # Un grand catalogue multiplie les coïncidences dans les descriptions.
    threshold = max(1, 2 * (len(rows) // 16).bit_length() - 2)
    if limit == 20:
        threshold = max(1, threshold // 2)
    candidates = []
    for skill, level, found in rows:
        score = sum(weight * rarity[key] for key, (weight, _) in found.items())
        if score < threshold:
            continue
        terms = tuple(sorted({word for _, word in found.values()}))
        candidates.append((skill.canonical_id, skill.skill_id, level, Relevance(score, terms)))
    return rank_suggestions(candidates, limit)
