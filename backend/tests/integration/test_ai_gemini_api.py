"""Gemini (free tier) added from Settings > AI Providers: its options are
checked and stored, shown in the list, read back by the provider factory,
and its models are listed without the stored key ever leaving the server."""

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.ai import gemini
from app.ai.providers import get_provider_from_db_config
from app.api import routes_ai
from app.api.deps import get_db
from app.core.auth import require_auth
from app.core.crypto import encrypt_str
from app.db import models

pytestmark = pytest.mark.integration


@pytest.fixture
def ouvrir(session_factory, workspace, session_de):
    def api(role="admin", ws=1):
        app = FastAPI()
        app.include_router(routes_ai.router)

        def test_db():
            with session_factory() as session:
                yield session

        app.dependency_overrides.update({get_db: test_db, require_auth: lambda: session_de(ws, role)})
        return TestClient(app, raise_server_exceptions=False)
    return api


@pytest.fixture
def api(ouvrir):
    return ouvrir()


def ajouter(api, **extra):
    body = {"provider_type": "gemini", "name": "Gemini gratuit", "model": "gemini-2.5-flash",
            "api_key": "AIza-secret"}
    if extra:
        body["extra"] = extra
    return api.post("/ai/providers", json=body)


def test_un_gemini_ajoute_sans_option_est_en_gratuit_a_5_requetes_par_minute(api, db):
    r = ajouter(api)
    assert r.status_code == 200, r.text

    row = db.get(models.AiProviderConfig, r.json()["id"])
    assert json.loads(row.extra_json) == {"free_tier": True, "rpm": 5}
    listed = [p for p in api.get("/ai/providers").json()["providers"] if p["source"] == "db"]
    assert listed[0]["free_tier"] is True and listed[0]["rpm"] == 5
    assert "AIza" not in json.dumps(listed)


def test_les_options_sont_relues_par_le_fournisseur(api, db):
    r = ajouter(api, free_tier=True, rpm=10)
    row = db.get(models.AiProviderConfig, r.json()["id"])

    provider = get_provider_from_db_config(row)

    assert isinstance(provider, gemini.GeminiProvider)
    assert provider.options == gemini.GeminiOptions(free_tier=True, rpm=10)
    assert provider.options.min_interval == 6
    assert provider.api_key == "AIza-secret"


@pytest.mark.parametrize("extra", [{"rpm": 0}, {"rpm": 5000}, {"rpm": "5"}, {"rpm": True},
                                   {"free_tier": "yes"}])
def test_des_options_invalides_sont_refusees(api, extra):
    r = ajouter(api, **extra)
    assert r.status_code == 400


def test_passer_en_payant_se_fait_par_la_modification(api, db):
    pid = ajouter(api).json()["id"]
    r = api.put(f"/ai/providers/{pid}", json={"extra": {"free_tier": False, "rpm": 300}})
    assert r.status_code == 200
    listed = next(p for p in api.get("/ai/providers").json()["providers"] if p["id"] == pid)
    assert (listed["free_tier"], listed["rpm"]) == (False, 300)
    assert api.put(f"/ai/providers/{pid}", json={"extra": {"rpm": -1}}).status_code == 400


def test_les_autres_types_ne_recoivent_pas_d_options_gratuites(api):
    api.post("/ai/providers", json={"provider_type": "openai", "name": "o", "model": "gpt-4o",
                                    "api_key": "sk-x"})
    listed = api.get("/ai/providers").json()["providers"]
    assert "free_tier" not in listed[0]


def test_les_modeles_se_listent_avec_la_cle_saisie(api, monkeypatch):
    seen = []
    monkeypatch.setattr(gemini, "list_models",
                        lambda key: seen.append(key) or [{"id": "gemini-2.5-flash"}])

    r = api.post("/ai/providers/gemini/models", json={"api_key": " AIza-typed "})

    assert r.status_code == 200
    assert r.json() == {"models": [{"id": "gemini-2.5-flash"}]}
    assert seen == ["AIza-typed"]


def test_les_modeles_se_listent_avec_la_cle_enregistree_du_client_seulement(api, db, monkeypatch):
    seen = []
    monkeypatch.setattr(gemini, "list_models", lambda key: seen.append(key) or [])
    db.add_all([
        models.AiProviderConfig(id=7, workspace_id=1, provider_type="gemini", name="a", model="m",
                                api_key_enc=encrypt_str("AIza-client-1"), extra_json="{}"),
        models.AiProviderConfig(id=8, workspace_id=2, provider_type="gemini", name="b", model="m",
                                api_key_enc=encrypt_str("AIza-client-2"), extra_json="{}"),
    ])
    db.commit()

    assert api.post("/ai/providers/gemini/models", json={"provider_id": 7}).status_code == 200
    assert api.post("/ai/providers/gemini/models", json={"provider_id": 8}).status_code == 404
    assert seen == ["AIza-client-1"]


def test_une_erreur_gemini_est_rendue_lisible(api, monkeypatch):
    def refuse(key):
        raise gemini.GeminiError("Gemini rejected the API key")
    monkeypatch.setattr(gemini, "list_models", refuse)

    r = api.post("/ai/providers/gemini/models", json={"api_key": "bad"})

    assert r.status_code == 400
    assert "rejected the API key" in r.json()["detail"]


def test_lister_les_modeles_est_reserve_aux_admins(ouvrir):
    assert ouvrir(role="analyst").post("/ai/providers/gemini/models", json={"api_key": "k"}).status_code == 403
    assert ouvrir().post("/ai/providers/gemini/models", json={}).status_code == 400


def test_un_mistral_s_ajoute_avec_une_cle_obligatoire(api):
    body = {"provider_type": "mistral", "name": "Mistral", "model": "mistral-large-latest"}
    assert api.post("/ai/providers", json=body).status_code == 400
    assert api.post("/ai/providers", json={**body, "api_key": "cle"}).status_code == 200
    listed = [p for p in api.get("/ai/providers").json()["providers"] if p["source"] == "db"]
    assert [p["provider_type"] for p in listed] == ["mistral"]
