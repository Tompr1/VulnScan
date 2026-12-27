"""Ce qui a changé entre deux configurations."""
import random
import time

from app.network_devices.comparison import MAX_LINES, _changes, compare


def test_un_changement_montre_son_contexte_et_le_bloc_ou_il_est():
    avant = "config a\n  edit 1\n    set x 1\n    set y 1\n    set z 1\n    set w 1\n    set v 1\n  next\nend"

    resultat = compare(avant, avant.replace("set w 1", "set w 2\n    set u 3"))

    [bloc] = resultat.hunks
    assert (resultat.added, resultat.removed, bloc.within, bloc.before_line) == (2, 1, ["config a", "edit 1"], 3)
    assert [c for c, _ in bloc.lines] == [" ", " ", " ", "-", "+", "+", " ", " ", " "]


def test_deux_textes_egaux_et_deux_textes_sans_rien_de_commun():
    assert compare("a\nb", "a\nb").hunks == []
    tout = compare("\n".join(f"a{i}" for i in range(MAX_LINES)), "\n".join(f"b{i}" for i in range(MAX_LINES)))
    assert tout.truncated and tout.added == tout.removed == MAX_LINES
    assert sum(len(h.lines) for h in tout.hunks) == MAX_LINES


def test_les_changements_reconstruisent_toujours_le_second_texte():
    hasard = random.Random(3)
    for _ in range(2000):
        a = [" " * hasard.randrange(3) + hasard.choice("abcdxyz") for _ in range(hasard.randrange(1, 30))]
        b = list(a)
        for _ in range(hasard.randrange(6)):
            place = hasard.randrange(len(b) + 1)
            b[place:place + hasard.randrange(2)] = [hasard.choice("abcq")] * hasard.randrange(3) or ["r"]
        refait, position = [], 0
        for i1, i2, j1, j2 in _changes(a, b):
            refait += a[position:i1] + b[j1:j2]
            position = i2
        assert refait + a[position:] == b
        blocs = compare("\n".join(a), "\n".join(b)).hunks
        for bloc in blocs:
            avant = [t for c, t in bloc.lines if c != "+"]
            assert a[bloc.before_line - 1:][:len(avant)] == avant


def test_une_grande_configuration_reste_rapide():
    a = [x for i in range(20000) for x in (f"edit {i}", f"  set port {i % 40}", "  set action accept", "next")]
    b = list(a)
    for i in range(0, len(b), 500):
        b[i + 1] = "  set port changé"
    debut = time.monotonic()

    assert compare("\n".join(a), "\n".join(b)).added == 160
    assert time.monotonic() - debut < 5
