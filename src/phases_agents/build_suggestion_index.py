"""Construit ou actualise les exemples locaux à côté de la configuration."""

import argparse
import json
import os
import tempfile
from datetime import date
from pathlib import Path

from .registry import _imported_registry_skills, _validated_registry_skills
from .skill_runtime import load_skill_runtime_config, resolve_skill_registry
from .suggestion_index import MAX_BYTES, fingerprint, index_path, read_index
from .suggestion_search import features

# Formulations génériques, associées aux notions des métadonnées.
# Le fichier généré accepte aussi des formulations éditées manuellement.
EXAMPLES = (
    ("seo", "Pourquoi personne ne trouve ma page dans les résultats de recherche ?",
     "Why doesn't my page show up in search results?"),
    ("indexing", "Mon article apparaît-il dans les moteurs de recherche ?",
     "Can search engines find my article?"),
    ("backlink", "Qui fait un lien vers mes pages ?", "Which websites link to my pages?"),
    ("keyword", "Quels mots tapent mes lecteurs ?", "What words do readers search for?"),
    ("performance", "Cette page met une éternité à s'ouvrir.", "This page takes forever to open."),
    ("accessibility", "Peut-on parcourir ce site sans souris ?", "Can I use the site without a mouse?"),
    ("contrast", "Le gris sur blanc se lit mal.", "Is the grey text legible against white?"),
    ("transcribe", "Mets par écrit ce que dit l'enregistrement.", "Write down what the recording says."),
    ("caption", "Affiche à l'écran ce que disent les intervenants.", "Put the spoken words on screen."),
    ("resize", "Adapte la photo aux dimensions demandées.", "Fit this photo to the required dimensions."),
    ("crop", "Garde seulement la partie centrale de la photo.", "Keep only the middle of the picture."),
    ("clarity", "Rends ce passage plus facile à comprendre.", "Make this passage easier to understand."),
    ("proofread", "Y a-t-il des fautes dans ce texte ?", "Spot spelling mistakes in my text."),
    ("writing", "Aide-moi à formuler mon brouillon.", "Help me put my draft into words."),
    ("rewrite", "Dis la même chose avec d'autres mots.", "Say the same thing in different words."),
    ("summary", "Donne-moi les points importants.", "Give me the main points."),
    ("translate", "Passe ce passage dans une autre langue.", "Put this passage into another language."),
    ("spreadsheet", "Organise les montants en colonnes.", "Put the figures into rows and columns."),
    ("presentation", "Prépare des diapositives pour la réunion.", "Prepare slides for the meeting."),
    ("chart", "Montre ces chiffres sous forme de courbe.", "Plot these numbers as a line graph."),
    ("backup", "Comment garder une copie de secours ?", "How can I keep a spare copy?"),
    ("storage", "Qu'est-ce qui remplit mon disque ?", "What's taking up disk space?"),
    ("privacy", "Qui garde les informations sur mes visiteurs ?", "Who keeps my visitors' personal details?"),
    ("authentication", "Vérifie la connexion des utilisateurs.", "Check how users sign in."),
    ("invoice", "Prépare la facture du client.", "Prepare an invoice for the customer."),
    ("schedule", "Répartis les publications sur la semaine.", "Space the posts out over the week."),
    ("migration", "Comment transférer mes données ?", "How can I move my data across?"),
    ("license", "Ai-je le droit de réutiliser ce code ?", "Am I allowed to reuse this code?"),
    ("citation", "Retrouve les références de cet article.", "Find the references for this article."),
)


def generate(skill):
    name = skill.skill_id.replace("-", " ").replace("_", " ")
    _, primary = features(name)
    _, secondary = features(skill.description)
    # Privilégier le nom puis la description. Deux sujets au plus.
    rules = [row for row in EXAMPLES if row[0] in primary]
    rules += [row for row in EXAMPLES if row[0] in secondary - primary]
    if rules:
        return tuple(phrase for row in rules[:2] for phrase in row[1:])
    return (f"Peux-tu utiliser {name} ?", f"Can you use {name}?")


def build(config, today):
    config = config.absolute()
    dest = index_path(config)
    built = load_skill_runtime_config(config)
    if not built.ok:
        raise ValueError("Configuration ou index existant invalide")
    roots = json.loads(config.read_bytes())["roots"]
    if any(dest.resolve().is_relative_to(Path(r["path"]).resolve()) for r in roots):
        raise ValueError("L'index doit rester hors des racines de skills")
    resolved = resolve_skill_registry(built.runtime, [r["id"] for r in roots], today)
    if not resolved.ok or resolved.discovery_public().get("root_issues"):
        raise ValueError("Catalogue incomplet")
    previous = read_index(dest)
    updated = {}
    skills = (_validated_registry_skills(resolved.registry)
              + _imported_registry_skills(resolved.registry))
    for skill in skills:
        digest = fingerprint(skill)
        entry = previous.get(skill.skill_id)
        updated[skill.skill_id] = (entry if entry and entry[0] == digest
                                  else (digest, generate(skill)))
    if updated != previous or not dest.exists():
        data = {"version": 1, "skills": {
            name: {"sha256": digest, "phrases": phrases}
            for name, (digest, phrases) in updated.items()}}
        raw = (json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
        if len(raw) > MAX_BYTES:
            raise ValueError("Index trop grand")
        tmp = tempfile.NamedTemporaryFile(dir=dest.parent, delete=False)
        try:
            with tmp:
                tmp.write(raw)
            read_index(Path(tmp.name))
            os.replace(tmp.name, dest)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    return len(updated)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--today", type=date.fromisoformat, default=date.today())
    args = parser.parse_args()
    try:
        count = build(args.config, args.today)
    except (OSError, ValueError, RecursionError) as exc:
        parser.exit(1, f"Index non construit. {exc}\n")
    print(f"{count} skills. {index_path(args.config)}")
