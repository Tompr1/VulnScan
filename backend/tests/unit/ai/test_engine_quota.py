"""A provider quota used up mid-analysis keeps what was already analysed."""
import json
from types import SimpleNamespace

import pytest

from app.ai import engine
from app.ai.providers import AiResponse, QuotaExhaustedError


class FakeDb:
    def commit(self):
        pass


class ScriptedProvider:
    """Answers `ok` calls, then raises QuotaExhaustedError for good."""

    def __init__(self, ok: int, verdict: str = "true_positive"):
        self.ok = ok
        self.calls = 0
        self.verdict = verdict

    def generate(self, system_prompt, user_prompt, max_tokens=8192):
        self.calls += 1
        if self.calls > self.ok:
            raise QuotaExhaustedError("daily quota used up")
        ids = json.loads(user_prompt)
        return AiResponse(
            content=json.dumps({
                "finding_validations": {str(i): {"verdict": self.verdict} for i in ids},
                "executive_summary": f"batch {self.calls}",
            }),
            tokens_used=100, model="fake",
        )


@pytest.fixture(autouse=True)
def small_batches(monkeypatch):
    monkeypatch.setattr(engine.settings, "AI_BATCH_SIZE", 2)
    # The prompt is just the ids, so the fake can answer for them.
    monkeypatch.setattr(engine, "build_prompt",
                        lambda mode, findings, target: ("sys", json.dumps([f["id"] for f in findings])))


def _findings(n):
    return [{"id": i} for i in range(1, n + 1)]


def _run(provider, findings, **kw):
    return engine._run_batched(
        FakeDb(), SimpleNamespace(id=1, progress_json=None), provider, "validate",
        findings, "10.0.0.1", pct_from=0, pct_to=100, deadline=None, label="test", **kw,
    )


def test_le_quota_epuise_garde_les_lots_faits_et_liste_le_reste():
    provider = ScriptedProvider(ok=1)

    result, tokens, assessed = _run(provider, _findings(5))

    assert provider.calls == 2  # no call after the quota error
    assert assessed == 2 and tokens == 100
    assert set(result["finding_validations"]) == {"1", "2"}
    quota = [f for f in result["_failed_batches"] if f["finish_reason"] == "quota"]
    assert [f["finding_ids"] for f in quota] == [[3, 4], [5]]
    assert result["_quota_stop"] == "daily quota used up"
    assert result["executive_summary"].startswith("Stopped early: 3 finding(s) were not analysed")
    assert "batch 1" in result["executive_summary"]


def test_le_quota_epuise_des_le_premier_lot_fait_echouer_l_analyse():
    with pytest.raises(QuotaExhaustedError, match="daily quota"):
        _run(ScriptedProvider(ok=0), _findings(3))


def test_sauf_si_l_appelant_a_deja_des_resultats_a_garder():
    result, _, assessed = _run(ScriptedProvider(ok=0), _findings(3), fail_if_quota_first=False)
    assert assessed == 0
    assert result["_quota_stop"]
    assert result["executive_summary"].startswith("Stopped early: 3 finding(s)")


def test_en_deux_etapes_l_etape_2_est_sautee_si_le_quota_tombe_en_etape_1():
    provider = ScriptedProvider(ok=1)

    result, tokens = engine._run_two_stage(
        FakeDb(), SimpleNamespace(id=1, progress_json=None), provider, _findings(3), "t",
    )

    assert provider.calls == 2
    assert result["_two_stage"]["stage2_skipped"] == "quota"
    assert set(result["finding_validations"]) == {"1", "2"}
    assert result["attack_chains"] == []


def test_en_deux_etapes_le_quota_en_etape_2_garde_les_verdicts_de_l_etape_1():
    provider = ScriptedProvider(ok=2)  # stage 1 = 2 batches, then out of quota

    result, _ = engine._run_two_stage(
        FakeDb(), SimpleNamespace(id=1, progress_json=None), provider, _findings(3), "t",
    )

    assert set(result["finding_validations"]) == {"1", "2", "3"}
    assert result["_two_stage"]["deep_analysed"] == 0
    assert result["executive_summary"].startswith("Stopped early")
