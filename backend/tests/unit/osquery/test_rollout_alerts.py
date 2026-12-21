"""L'arrêt des mises à jour d'osquery, annoncé sur les canaux du client."""
from datetime import datetime, timezone

import pytest

from app.core.workspace_settings import DEFAULT_NOTIFICATION_PREFS
from app.osquery.rollout import EVENT, Failure, UpdatesStopped
from app.scan_jobs.notifications import EmailChannel, Integration, ScanNotifier, SlackChannel, TeamsChannel, WebhookChannel
from tests.fakes import SpyChannel, StubIntegrationSource

URL = "https://soc.example/#/c/1/settings"
ALERTE = UpdatesStopped("Acme <1>", "5.24.1", (Failure(3, "PC-3", "silent", datetime(2026, 12, 21, tzinfo=timezone.utc)),), 7, URL)


@pytest.mark.parametrize("canal", [SlackChannel, TeamsChannel, WebhookChannel, EmailChannel])
def test_chaque_canal_nomme_le_client_et_l_appareil(canal):
    envois = []

    canal(lambda *args: envois.append(args)).agent_updates_stopped({"url": "x"}, ALERTE)

    [envoi] = envois
    assert "Acme" in str(envoi) and "PC-3" in str(envoi) and "5.24.1" in str(envoi)


def test_l_alerte_suit_les_preferences_du_client():
    slack, email = SpyChannel(), SpyChannel()
    source = StubIntegrationSource([Integration("slack", {}), Integration("email", {})], {EVENT: {"slack": True, "email": False, "webhook": False}})

    ScanNotifier(source, {"slack": slack, "email": email}).agent_updates_stopped(1, ALERTE)

    assert len(slack.alerts) == 1 and email.alerts == []
    assert DEFAULT_NOTIFICATION_PREFS[EVENT] == {"email": True, "slack": True, "webhook": True}
