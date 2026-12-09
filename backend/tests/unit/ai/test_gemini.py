"""Gemini over REST, free tier: pacing, 429 handling, answers, model list."""
import json

import httpx
import pytest

from app.ai.gemini import (
    GeminiError,
    GeminiOptions,
    GeminiProvider,
    list_models,
)
from app.ai.providers import EmptyResponseError, QuotaExhaustedError
from tests.fakes import FakeClock


def _answer(text='{"ok": true}', finish="STOP", **usage):
    return httpx.Response(200, json={
        "candidates": [{"content": {"role": "model", "parts": [{"text": text}]},
                        "finishReason": finish}],
        "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5,
                          "totalTokenCount": 15, **usage},
        "modelVersion": "gemini-2.5-flash-001",
    })


def _quota(quota_id, value="20", delay=None):
    details = [{
        "@type": "type.googleapis.com/google.rpc.QuotaFailure",
        "violations": [{
            "quotaMetric": "generativelanguage.googleapis.com/generate_content_free_tier_requests",
            "quotaId": quota_id, "quotaValue": value,
        }],
    }]
    if delay:
        details.append({"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": delay})
    return httpx.Response(429, json={"error": {
        "code": 429, "status": "RESOURCE_EXHAUSTED",
        "message": "You exceeded your current quota", "details": details,
    }})


class FakeGemini:
    """Plays back responses in order and records the requests."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def _provider(fake, clock=None, options=None, timeout=600):
    clock = clock or FakeClock()
    return GeminiProvider(
        "AIza-test", "gemini-2.5-flash", options or GeminiOptions(free_tier=True, rpm=5),
        http=httpx.Client(transport=httpx.MockTransport(fake)),
        timeout=timeout, clock=clock.monotonic, sleep=clock.advance,
    ), clock


def test_la_requete_suit_l_api_rest_et_la_cle_reste_hors_de_l_url():
    fake = FakeGemini(_answer())
    p, _ = _provider(fake)

    resp = p.generate("system", "user", max_tokens=2048)

    req = fake.requests[0]
    assert req.url.path == "/v1beta/models/gemini-2.5-flash:generateContent"
    assert "AIza" not in str(req.url)
    assert req.headers["x-goog-api-key"] == "AIza-test"
    body = json.loads(req.content)
    assert body["systemInstruction"]["parts"][0]["text"] == "system"
    assert body["contents"][0]["parts"][0]["text"] == "user"
    assert body["generationConfig"]["maxOutputTokens"] == 2048
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    assert resp.content == '{"ok": true}'
    assert resp.tokens_used == 15
    assert resp.meta["served_model"] == "gemini-2.5-flash-001"


def test_le_prefixe_models_est_accepte():
    fake = FakeGemini(_answer())
    p = GeminiProvider("k", "models/gemini-2.5-flash-lite",
                       http=httpx.Client(transport=httpx.MockTransport(fake)))
    p.generate("s", "u")
    assert fake.requests[0].url.path.endswith("/models/gemini-2.5-flash-lite:generateContent")


def test_les_parties_de_reflexion_ne_font_pas_partie_de_la_reponse():
    fake = FakeGemini(httpx.Response(200, json={"candidates": [{
        "content": {"parts": [{"text": "je réfléchis", "thought": True}, {"text": '{"a": 1}'}]},
        "finishReason": "STOP"}], "usageMetadata": {"thoughtsTokenCount": 40}}))
    p, _ = _provider(fake)
    resp = p.generate("s", "u")
    assert resp.content == '{"a": 1}'
    assert resp.meta["reasoning_tokens"] == 40


def test_en_gratuit_les_appels_sont_espaces_selon_le_nombre_par_minute():
    fake = FakeGemini(_answer(), _answer(), _answer())
    p, clock = _provider(fake, options=GeminiOptions(free_tier=True, rpm=5))
    t0 = clock.now

    p.generate("s", "u")
    assert clock.now == t0  # the first call never waits
    p.generate("s", "u")
    assert clock.now == pytest.approx(t0 + 12)  # 60 / 5
    clock.advance(30)  # time spent elsewhere counts
    before = clock.now
    p.generate("s", "u")
    assert clock.now == before


def test_hors_gratuit_aucun_espacement():
    fake = FakeGemini(_answer(), _answer())
    p, clock = _provider(fake, options=GeminiOptions(free_tier=False, rpm=5))
    t0 = clock.now
    p.generate("s", "u")
    p.generate("s", "u")
    assert clock.now == t0


def test_un_429_par_minute_est_attendu_le_temps_indique_puis_rejoue():
    fake = FakeGemini(_quota("GenerateRequestsPerMinutePerProjectPerModel-FreeTier", "5", "36s"),
                      _answer())
    p, clock = _provider(fake)
    t0 = clock.now

    resp = p.generate("s", "u")

    assert len(fake.requests) == 2
    assert clock.now == pytest.approx(t0 + 36)
    assert resp.meta["rate_limit_wait_seconds"] == 36


def test_le_quota_du_jour_epuise_arrete_sans_attendre():
    fake = FakeGemini(_quota("GenerateRequestsPerDayPerProjectPerModel-FreeTier", "20", "50000s"))
    p, clock = _provider(fake)
    t0 = clock.now

    with pytest.raises(QuotaExhaustedError, match=r"daily quota.*20 requests a day.*midnight Pacific"):
        p.generate("s", "u")
    assert len(fake.requests) == 1
    assert clock.now == t0


def test_un_modele_absent_du_gratuit_est_explique():
    fake = FakeGemini(_quota("GenerateRequestsPerMinutePerProjectPerModel-FreeTier", "0", "10s"))
    p, _ = _provider(fake)
    with pytest.raises(QuotaExhaustedError, match="not available on the free tier"):
        p.generate("s", "u")
    assert len(fake.requests) == 1


def test_les_429_sans_fin_finissent_par_abandonner():
    fake = FakeGemini(*[_quota("GenerateRequestsPerMinute", "5", "5s")] * 5)
    p, _ = _provider(fake)
    with pytest.raises(QuotaExhaustedError, match="keeps refusing"):
        p.generate("s", "u")
    assert len(fake.requests) == 5


def test_l_attente_ne_depasse_pas_le_budget_d_un_appel():
    fake = FakeGemini(_quota("GenerateRequestsPerMinute", "5", "60s"), _answer())
    p, _ = _provider(fake, timeout=30)
    with pytest.raises(GeminiError, match="longer than the 30s"):
        p.generate("s", "u")
    assert len(fake.requests) == 1


def test_un_serveur_surcharge_est_rejoue_avec_un_delai_croissant():
    overloaded = httpx.Response(503, json={"error": {"code": 503, "status": "UNAVAILABLE",
                                                     "message": "The model is overloaded."}})
    fake = FakeGemini(overloaded, httpx.ConnectError("boom"), _answer())
    p, clock = _provider(fake)
    t0 = clock.now
    p.generate("s", "u")
    assert len(fake.requests) == 3
    assert clock.now == pytest.approx(t0 + 2 + 4)


@pytest.mark.parametrize("status,message,expected", [
    (400, "API key not valid. Please pass a valid API key.", "rejected the API key"),
    (400, "User location is not supported for the API use without a billing account linked.",
     "billing account"),
    (404, "models/gemini-9 is not found", "does not exist for this key"),
    (403, "Permission denied", "refused access"),
])
def test_les_erreurs_disent_quoi_faire(status, message, expected):
    fake = FakeGemini(httpx.Response(status, json={"error": {"code": status, "message": message}}))
    p, _ = _provider(fake)
    with pytest.raises(GeminiError, match=expected):
        p.generate("s", "u")
    assert len(fake.requests) == 1


def test_une_reponse_tronquee_n_est_pas_rejouee_par_le_moteur():
    fake = FakeGemini(_answer(text='{"finding_valid', finish="MAX_TOKENS"))
    p, _ = _provider(fake)
    with pytest.raises(EmptyResponseError) as e:
        p.generate("s", "u")
    assert e.value.finish_reason == "length"
    assert e.value.tokens_used == 15


def test_un_prompt_bloque_est_une_reponse_vide():
    fake = FakeGemini(httpx.Response(200, json={"promptFeedback": {"blockReason": "SAFETY"}}))
    p, _ = _provider(fake)
    with pytest.raises(EmptyResponseError, match="blocked") as e:
        p.generate("s", "u")
    assert e.value.finish_reason == "safety"


def test_sans_cle_pas_de_fournisseur():
    with pytest.raises(ValueError, match="aistudio.google.com"):
        GeminiProvider("", "gemini-2.5-flash")


@pytest.mark.parametrize("extra,free,rpm", [
    ({}, True, 5),  # rows saved before the options existed: free, the safe side
    ({"free_tier": False, "rpm": 300}, False, 300),
    ({"free_tier": True, "rpm": "abc"}, True, 5),
    ({"rpm": 0}, True, 5),
    ({"rpm": 99999}, True, 1000),
])
def test_options_lues_depuis_la_configuration(extra, free, rpm):
    o = GeminiOptions.from_extra(extra)
    assert (o.free_tier, o.rpm) == (free, rpm)


def test_la_liste_des_modeles_garde_le_texte_et_propose_flash_en_premier():
    def models(request):
        assert request.headers["x-goog-api-key"] == "AIza-test"
        assert "key=" not in str(request.url)
        return httpx.Response(200, json={"models": [
            {"name": "models/gemini-2.0-flash", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-2.5-flash-lite", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-2.5-flash", "displayName": "Gemini 2.5 Flash",
             "supportedGenerationMethods": ["generateContent", "countTokens"], "thinking": True},
            {"name": "models/gemini-3-flash-preview", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-embedding-001", "supportedGenerationMethods": ["embedContent"]},
            {"name": "models/gemini-2.5-flash-preview-tts", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemma-3-27b-it", "supportedGenerationMethods": ["generateContent"]},
        ]})

    found = list_models("AIza-test", httpx.Client(transport=httpx.MockTransport(models)))

    assert [m["id"] for m in found] == [
        "gemini-2.5-flash", "gemini-2.0-flash", "gemini-2.5-flash-lite",
        "gemini-2.5-pro", "gemini-3-flash-preview",
    ]
    assert found[0]["name"] == "Gemini 2.5 Flash" and found[0]["thinking"] is True
    assert found[-1]["preview"] is True


def test_la_liste_des_modeles_suit_les_pages():
    pages = iter([
        httpx.Response(200, json={"models": [{"name": "models/gemini-2.5-flash",
                                              "supportedGenerationMethods": ["generateContent"]}],
                                  "nextPageToken": "p2"}),
        httpx.Response(200, json={"models": [{"name": "models/gemini-2.5-pro",
                                              "supportedGenerationMethods": ["generateContent"]}]}),
    ])
    seen = []

    def handler(request):
        seen.append(request.url.params.get("pageToken"))
        return next(pages)

    found = list_models("k", httpx.Client(transport=httpx.MockTransport(handler)))
    assert seen == [None, "p2"]
    assert {m["id"] for m in found} == {"gemini-2.5-flash", "gemini-2.5-pro"}


def test_une_cle_refusee_au_listage_est_expliquee():
    def handler(request):
        return httpx.Response(400, json={"error": {"code": 400, "message": "API key not valid."}})
    with pytest.raises(GeminiError, match="rejected the API key"):
        list_models("bad", httpx.Client(transport=httpx.MockTransport(handler)))
