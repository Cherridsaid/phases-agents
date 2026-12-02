from types import SimpleNamespace

from phases_agents.suggestion_search import features, suggestions


def document(name, description):
    return SimpleNamespace(canonical_id=name, skill_id=name, description=description), "IMPORTED"


def test_bilingual_and_phrase_matches_are_deterministic():
    docs = [document("tempo", "Page performance"), document("listing", "SEO")]
    for task, expected in (("Elle est LENTE.", "tempo"),
                           ("Ce magasin ne sort pas sur Google.", "listing")):
        assert suggestions(task, docs) == suggestions(task, list(reversed(docs)))
        assert [row[1] for row in suggestions(task, docs)] == [expected]


def test_phrases_respect_adjacency_and_distinct_term_budget():
    assert "password" in features("mot de passe", query=True)[1]
    assert "password" not in features("mot sans aucun passe", query=True)[1]
    prefix = " ".join(f"mot{i}" for i in range(64))
    assert "password" not in features(prefix + " mot de passe", query=True)[1]


def test_catalogue_frequency_and_confidence():
    common = [document(f"review-{i}", "Review folders and folders") for i in range(80)]
    rare = document("printing", "Review risograph printing")
    near = document("paper", "Review risograph editions")
    docs = common + [near, rare]
    assert suggestions("review", docs) == ()
    ranking = suggestions("review risograph printing", docs)
    assert [r[1] for r in ranking] == ["printing", "paper"]
    assert ranking[0][-1].score > ranking[1][-1].score
    assert suggestions("comment peux-tu m'aider", docs) == ()


def test_wide_threshold_adds_only_positive_lower_scores():
    docs = [document(f"item-{i:03}", "papier") for i in range(80)]
    docs.append(document("papier-velin", "papier"))
    assert suggestions("papier", docs) == ()
    wide = suggestions("papier", docs, limit=20)
    assert len(wide) == 1 and wide[0][1] == "papier-velin"
    assert suggestions("zzz", docs, limit=20) == ()
