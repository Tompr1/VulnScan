"""Mistral: OpenAI-format API, reasoning chunks, truncation, configuration."""
import json
from types import SimpleNamespace

import httpx
import pytest
from openai import OpenAI

from app.ai.providers import (
    EmptyResponseError,
    MistralProvider,
    get_provider,
    get_provider_from_db_config,
)
from app.core.config import settings
from app.core.crypto import encrypt_str


def _provider(content, finish="stop"):
    """A provider whose HTTP layer is faked; returns it with the requests seen."""
    seen: list[httpx.Request] = []

    def answer(request):
        seen.append(request)
        return httpx.Response(200, json={
            "id": "x", "object": "chat.completion", "created": 1, "model": "mistral-large-4",
            "choices": [{"index": 0, "finish_reason": finish,
                         "message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        })

    p = MistralProvider("cle-test", "mistral-large-latest")
    p.client = OpenAI(api_key="cle-test", base_url=p.client.base_url,
                      http_client=httpx.Client(transport=httpx.MockTransport(answer)))
    return p, seen


def test_la_requete_part_chez_mistral_en_mode_json():
    p, seen = _provider('{"ok": true}')

    resp = p.generate("system", "user", max_tokens=2048)

    assert str(seen[0].url) == "https://api.mistral.ai/v1/chat/completions"
    assert seen[0].headers["authorization"] == "Bearer cle-test"
    body = json.loads(seen[0].content)
    assert body["model"] == "mistral-large-latest"
    assert body["max_tokens"] == 2048
    assert body["response_format"] == {"type": "json_object"}
    assert (resp.content, resp.tokens_used) == ('{"ok": true}', 15)


def test_les_blocs_de_reflexion_ne_font_pas_partie_de_la_reponse():
    p, _ = _provider([
        {"type": "thinking", "thinking": [{"type": "text", "text": "je réfléchis"}]},
        {"type": "text", "text": '{"a": 1}'},
    ])
    assert p.generate("s", "u").content == '{"a": 1}'


@pytest.mark.parametrize("finish", ["length", "model_length"])
def test_une_reponse_tronquee_est_signalee_comme_telle(finish):
    p, _ = _provider('{"a": ', finish)
    with pytest.raises(EmptyResponseError) as e:
        p.generate("s", "u")
    assert e.value.finish_reason == "length"


def test_le_fournisseur_se_construit_depuis_la_base():
    cfg = SimpleNamespace(provider_type="mistral", name="M", model="mistral-small-latest",
                          api_key_enc=encrypt_str("cle"), endpoint=None, extra_json="{}")
    p = get_provider_from_db_config(cfg)
    assert isinstance(p, MistralProvider)
    assert (p.model_name, p.client.api_key) == ("mistral-small-latest", "cle")

    cfg.api_key_enc = None
    with pytest.raises(ValueError, match="no API key"):
        get_provider_from_db_config(cfg)


def test_le_fournisseur_se_construit_depuis_l_environnement(monkeypatch):
    monkeypatch.setattr(settings, "MISTRAL_API_KEY", "")
    assert "mistral" not in [p["id"] for p in settings.available_ai_providers()]
    with pytest.raises(ValueError, match="MISTRAL_API_KEY"):
        get_provider("mistral")

    monkeypatch.setattr(settings, "MISTRAL_API_KEY", "cle")
    assert "mistral" in [p["id"] for p in settings.available_ai_providers()]
    assert isinstance(get_provider("mistral"), MistralProvider)
