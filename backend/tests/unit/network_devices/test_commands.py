"""Le catalogue de commandes : complet pour chaque système, et incapable de modifier un équipement."""
import pytest

from app.network_devices.commands import COMMAND_SETS, FORTIOS_ENTER_GLOBAL, Platform, Purpose, is_read_only
from app.network_devices.domain import Vendor

TOUTES = [(p, c) for p, s in COMMAND_SETS.items() for c in s.commands]


def test_chaque_systeme_a_ses_commandes():
    assert set(COMMAND_SETS) == set(Platform)
    assert {p.vendor for p in Platform} == set(Vendor)
    assert all(p.label for p in Platform)


@pytest.mark.parametrize("systeme", Platform)
def test_version_et_configuration_reposent_sur_une_commande_confirmee(systeme):
    # La configuration d'un pare-feu Sophos se lit par son API.
    buts = [Purpose.VERSION] + [Purpose.CONFIG] * (systeme is not Platform.SOPHOS_SFOS)
    for but in buts:
        assert COMMAND_SETS[systeme].of(but)[0].confirmed
    assert COMMAND_SETS[systeme].of(Purpose.HARDWARE) and COMMAND_SETS[systeme].of(Purpose.STATE)


@pytest.mark.parametrize("systeme", Platform)
def test_aucune_commande_en_double(systeme):
    textes = [c.text for c in COMMAND_SETS[systeme].commands]
    assert len(textes) == len(set(textes))


@pytest.mark.parametrize("systeme, commande", TOUTES, ids=lambda v: getattr(v, "text", v))
def test_tout_le_catalogue_ne_fait_qu_afficher(systeme, commande):
    assert is_read_only(systeme, commande.text)


@pytest.mark.parametrize("systeme, texte", [
    (Platform.FORTIOS, FORTIOS_ENTER_GLOBAL), (Platform.FORTIOS, "execute reboot"),
    (Platform.FORTIOS, "diagnose sys session clear"), (Platform.FORTIOS, "diagnose debug enable"),
    (Platform.FORTIOS, "diagnose sys kill 11 1"), (Platform.FORTIOS, "diagnose test authserver ldap a b c"),
    (Platform.FORTIOS, "show | grep ."), (Platform.FORTIOS, "show\nexecute reboot"), (Platform.FORTIOS, "show\n"),
    (Platform.FORTISWITCH, "diagnose ip address delete list"),
    (Platform.AOS_CX, "configure terminal"), (Platform.AOS_CX, "show version; reload"), (Platform.AOS_CX, "show"),
    (Platform.AOS_CX, "show tech"), (Platform.AOS_S, "erase startup-config"),
    (Platform.ARUBAOS, "encrypt disable"), (Platform.ARUBAOS, "show license passphrase"),
    (Platform.ARUBA_INSTANT, "show running-config no-encrypt"), (Platform.COMWARE, "system-view"),
    (Platform.COMWARE, "reset saved-configuration"),
    (Platform.CISCO_IOS, "configure terminal"), (Platform.CISCO_IOS_XE, "write memory"), (Platform.CISCO_IOS, "show tech-support"),
    (Platform.CISCO_IOS, "show running-config | redirect tftp://10.0.0.1/x"), (Platform.CISCO_NXOS, "copy running-config startup-config"),
    (Platform.CISCO_ASA, "more system:running-config"), (Platform.CISCO_ASA, "enable"), (Platform.CISCO_ASA, "clear configure all"),
])
def test_ce_qui_agit_ou_revele_les_secrets_est_refuse(systeme, texte):
    assert not is_read_only(systeme, texte)
