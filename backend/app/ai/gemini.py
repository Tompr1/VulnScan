"""
Google Gemini over its REST API (generativelanguage.googleapis.com), sized
for the free tier of a Google AI Studio key.

Why REST and not an SDK: the old ``google-generativeai`` package is
end-of-life, and two HTTP calls (generateContent, models.list) do not need
one. The HTTP layer is an injected ``httpx.Client`` so tests plug a
MockTransport; the clock and sleep are injected for the same reason.

What the free tier changes:
- few requests per minute: calls are spaced ``60 / rpm`` seconds apart, and a
  429 on a per-minute quota is waited out (Google says how long in RetryInfo);
- few requests per day: a 429 on a per-day quota, or a quota of 0 (model not
  offered on the free tier), cannot be waited out inside an analysis, so it
  raises QuotaExhaustedError and the engine keeps the batches already done;
- what is sent may be used by Google to improve its products (shown in the UI).
"""
from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass

import httpx

from app.ai.providers import (
    AiProvider,
    AiResponse,
    EmptyResponseError,
    QuotaExhaustedError,
)

logger = logging.getLogger("v0cday.ai.gemini")

API_BASE = "https://generativelanguage.googleapis.com/v1beta"
KEY_PAGE = "https://aistudio.google.com/apikey"

# Free-tier per-minute limits differ per model and change over time; 5 is
# the lowest seen on a Flash model, so a free key is never paced too fast.
DEFAULT_FREE_RPM = 5

# How often a transient failure (5xx, network, per-minute 429) is retried.
MAX_RETRIES = 4
# Longest single wait accepted for a per-minute 429. Longer than this the
# quota is not a per-minute one, whatever its name says.
MAX_RETRY_DELAY = 120.0

# finishReason values that mean "no usable answer", mapped to the engine's
# vocabulary: "length" tells the engine that a retry would end the same way.
_FINISH_EMPTY = {
    "MAX_TOKENS": "length",
    "SAFETY": "safety",
    "RECITATION": "recitation",
    "BLOCKLIST": "blocklist",
    "PROHIBITED_CONTENT": "prohibited_content",
    "SPII": "spii",
    "OTHER": "other",
}

# Vulnerability findings read like attack material (exploit, payload, RCE);
# the default thresholds block some of them. Only high-probability harm is
# blocked, which still leaves Google's non-configurable filters in place.
_SAFETY_SETTINGS = [
    {"category": c, "threshold": "BLOCK_ONLY_HIGH"}
    for c in (
        "HARM_CATEGORY_DANGEROUS_CONTENT",
        "HARM_CATEGORY_HARASSMENT",
        "HARM_CATEGORY_HATE_SPEECH",
        "HARM_CATEGORY_SEXUALLY_EXPLICIT",
    )
]

# Models that answer generateContent but are no use for text analysis.
_NOT_TEXT = re.compile(r"(embedding|tts|image|imagen|veo|aqa|audio|live|robotics|computer-use)")


class GeminiError(RuntimeError):
    """A Gemini failure explained for the person reading the analysis."""


@dataclass(frozen=True)
class GeminiOptions:
    free_tier: bool = True
    rpm: int = DEFAULT_FREE_RPM

    @property
    def min_interval(self) -> float:
        """Seconds between two calls; 0 when not paced."""
        if not self.free_tier or self.rpm <= 0:
            return 0.0
        return 60.0 / self.rpm

    @classmethod
    def from_extra(cls, extra: dict | None) -> "GeminiOptions":
        """Read the options stored in ai_provider_configs.extra_json.

        A row saved before these options existed has none: it is treated as
        a free key, the safe side (slower, never wrong).
        """
        extra = extra or {}
        free = extra.get("free_tier", True)
        try:
            rpm = int(extra.get("rpm") or DEFAULT_FREE_RPM)
        except (TypeError, ValueError):
            rpm = DEFAULT_FREE_RPM
        return cls(free_tier=bool(free), rpm=max(1, min(rpm, 1000)))


def _parse_delay(value) -> float | None:
    """'36s', '1.5s' or '36.123456789s' (protobuf Duration) → seconds."""
    if not isinstance(value, str):
        return None
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)s\s*", value)
    return float(m.group(1)) if m else None


@dataclass(frozen=True)
class _ApiError:
    status_code: int
    status: str
    message: str
    retry_delay: float | None
    quota_ids: tuple[str, ...]
    quota_values: tuple[str, ...]

    @classmethod
    def from_response(cls, resp: httpx.Response) -> "_ApiError":
        try:
            err = (resp.json() or {}).get("error") or {}
        except ValueError:
            err = {}
        if not isinstance(err, dict):
            err = {}
        delay = None
        quota_ids: list[str] = []
        quota_values: list[str] = []
        for d in err.get("details") or []:
            if not isinstance(d, dict):
                continue
            kind = str(d.get("@type", ""))
            if kind.endswith("RetryInfo"):
                delay = _parse_delay(d.get("retryDelay"))
            elif kind.endswith("QuotaFailure"):
                for v in d.get("violations") or []:
                    if isinstance(v, dict):
                        quota_ids.append(str(v.get("quotaId", "")))
                        quota_values.append(str(v.get("quotaValue", "")))
        return cls(
            status_code=resp.status_code,
            status=str(err.get("status", "")),
            message=str(err.get("message", "") or resp.text[:300]).strip(),
            retry_delay=delay,
            quota_ids=tuple(quota_ids),
            quota_values=tuple(quota_values),
        )

    @property
    def is_daily(self) -> bool:
        return any("perday" in q.lower() for q in self.quota_ids)

    @property
    def is_not_offered(self) -> bool:
        """Quota of 0: the model is not part of this key's tier."""
        return "0" in self.quota_values

    def daily_limit(self) -> str:
        for q, v in zip(self.quota_ids, self.quota_values):
            if "perday" in q.lower() and v:
                return v
        return ""


def _explain(err: _ApiError, model: str) -> str:
    """A message that says what to do, not just what failed."""
    msg = err.message[:300]
    if err.status_code == 400 and "api key not valid" in msg.lower():
        return f"Gemini rejected the API key (create one at {KEY_PAGE})."
    if err.status_code == 400 and "location is not supported" in msg.lower():
        return ("Gemini refuses free use from the server's country: link a billing "
                "account to the Google Cloud project of this key, or use another provider.")
    if err.status_code == 403:
        return f"Gemini refused access ({msg}). Check that the key is allowed to call the Generative Language API."
    if err.status_code == 404:
        return f"Gemini model '{model}' does not exist for this key. Use 'Load models' to pick one."
    return f"Gemini error {err.status_code} {err.status}: {msg}"


class GeminiProvider(AiProvider):
    """Google Gemini — generateContent over REST, paced for the free tier."""
    name = "gemini"

    def __init__(
        self,
        api_key: str,
        model: str,
        options: GeminiOptions | None = None,
        *,
        http: httpx.Client | None = None,
        timeout: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        from app.core.config import settings as _s

        if not api_key:
            raise ValueError(f"Gemini needs an API key (free at {KEY_PAGE})")
        self.api_key = api_key
        # "models/gemini-x" (what models.list returns) and "gemini-x" both work.
        self.model = model.strip().removeprefix("models/")
        self.options = options or GeminiOptions()
        # Budget for one generate() call, waits included: the engine reserves
        # AI_CLI_TIMEOUT per call before starting it.
        self.timeout = float(timeout or _s.AI_CLI_TIMEOUT)
        self._http = http or httpx.Client(follow_redirects=False)
        self._clock = clock
        self._sleep = sleep
        self._last_call: float | None = None

    # ── pacing ───────────────────────────────────────────────────────────
    def _pace(self) -> float:
        """Wait until the next call is allowed; returns the seconds waited."""
        gap = self.options.min_interval
        if not gap or self._last_call is None:
            return 0.0
        wait = self._last_call + gap - self._clock()
        if wait > 0:
            self._sleep(wait)
            return wait
        return 0.0

    def _wait(self, seconds: float, started: float, why: str) -> None:
        if self._clock() - started + seconds >= self.timeout:
            raise GeminiError(
                f"Gemini is rate-limiting this key ({why}) for longer than the "
                f"{int(self.timeout)}s allowed per call. Lower the requests per "
                f"minute of this provider or retry later."
            )
        logger.info("Gemini: waiting %.1fs (%s)", seconds, why)
        self._sleep(seconds)

    # ── generateContent ──────────────────────────────────────────────────
    def generate(self, system_prompt: str, user_prompt: str,
                 max_tokens: int = 8192) -> AiResponse:
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "maxOutputTokens": max_tokens,
                "temperature": 0.2,
                "responseMimeType": "application/json",
            },
            "safetySettings": _SAFETY_SETTINGS,
        }
        url = f"{API_BASE}/models/{self.model}:generateContent"
        started = self._clock()
        waited = self._pace()

        for attempt in range(MAX_RETRIES + 1):
            remaining = self.timeout - (self._clock() - started)
            logger.info("Gemini: sending request (model=%s, attempt %d)", self.model, attempt + 1)
            self._last_call = self._clock()
            try:
                resp = self._http.post(
                    url, json=body,
                    headers={"x-goog-api-key": self.api_key},
                    timeout=max(30.0, remaining),
                )
            except httpx.HTTPError as e:
                if attempt == MAX_RETRIES:
                    raise GeminiError(f"Gemini unreachable: {type(e).__name__}: {e}") from e
                delay = 2.0 ** (attempt + 1)
                self._wait(delay, started, f"network error {type(e).__name__}")
                waited += delay
                continue

            if resp.status_code == 200:
                return self._parse(resp, max_tokens, waited)

            err = _ApiError.from_response(resp)
            if resp.status_code == 429:
                if err.is_not_offered:
                    raise QuotaExhaustedError(
                        f"Gemini model '{self.model}' is not available on the free tier "
                        f"of this key (quota 0). Pick another model or link a billing account."
                    )
                if err.is_daily:
                    limit = err.daily_limit()
                    raise QuotaExhaustedError(
                        f"Gemini daily quota for '{self.model}' is used up"
                        f"{f' ({limit} requests a day)' if limit else ''}. It resets at "
                        f"midnight Pacific time; a Flash-Lite model has a larger daily quota."
                    )
                delay = err.retry_delay or max(self.options.min_interval, 10.0)
                if attempt == MAX_RETRIES or delay > MAX_RETRY_DELAY:
                    raise QuotaExhaustedError(
                        f"Gemini keeps refusing requests for '{self.model}' (429: "
                        f"{err.message[:200]})."
                    )
                self._wait(delay, started, "per-minute quota")
                waited += delay
                continue
            if resp.status_code in (500, 502, 503, 504):
                if attempt == MAX_RETRIES:
                    raise GeminiError(_explain(err, self.model))
                delay = 2.0 ** (attempt + 1)
                self._wait(delay, started, f"{resp.status_code} {err.status or 'server error'}")
                waited += delay
                continue
            raise GeminiError(_explain(err, self.model))

        raise GeminiError("Gemini: no answer after retries")  # pragma: no cover

    def _parse(self, resp: httpx.Response, max_tokens: int, waited: float) -> AiResponse:
        try:
            data = resp.json()
        except ValueError as e:
            raise GeminiError(f"Gemini answered with invalid JSON: {resp.text[:200]}") from e

        usage = data.get("usageMetadata") or {}
        tokens = int(usage.get("totalTokenCount") or 0)
        prompt_tokens = int(usage.get("promptTokenCount") or 0)
        completion = int(usage.get("candidatesTokenCount") or 0)
        thoughts = int(usage.get("thoughtsTokenCount") or 0)

        block = (data.get("promptFeedback") or {}).get("blockReason")
        if block:
            raise EmptyResponseError(
                f"Gemini blocked the prompt (blockReason={block})",
                finish_reason=str(block).lower(), tokens_used=tokens,
            )
        candidates = data.get("candidates") or []
        if not candidates:
            raise EmptyResponseError("Gemini returned no candidate", tokens_used=tokens)
        cand = candidates[0]
        finish = str(cand.get("finishReason") or "")
        parts = (cand.get("content") or {}).get("parts") or []
        # Thought summaries (part.thought) are not the answer.
        content = "".join(
            p.get("text", "") for p in parts if isinstance(p, dict) and not p.get("thought")
        )
        logger.info(
            "Gemini: received %d tokens (model=%s finish=%s prompt=%d completion=%d "
            "thoughts=%d waited=%.1fs)",
            tokens, self.model, finish, prompt_tokens, completion, thoughts, waited,
        )
        if finish in _FINISH_EMPTY or not content.strip():
            reason = _FINISH_EMPTY.get(finish, finish.lower() or None)
            what = "a truncated answer" if content.strip() else "an empty answer"
            raise EmptyResponseError(
                f"{self.model} returned {what} (finishReason={finish or '-'}, "
                f"completion={completion}, thoughts={thoughts}, max_tokens={max_tokens})",
                finish_reason=reason, tokens_used=tokens,
            )
        return AiResponse(
            content=content, tokens_used=tokens, model=self.model,
            meta={
                "finish_reason": finish.lower(),
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion,
                "reasoning_tokens": thoughts,
                "served_model": data.get("modelVersion", ""),
                "rate_limit_wait_seconds": round(waited, 1),
                "free_tier": self.options.free_tier,
            },
        )


# ── models.list ──────────────────────────────────────────────────────────

def list_models(api_key: str, http: httpx.Client | None = None) -> list[dict]:
    """Text models this key can call. Listing costs no generate quota."""
    if not api_key:
        raise GeminiError(f"An API key is needed (free at {KEY_PAGE})")
    client = http or httpx.Client(timeout=20, follow_redirects=False)
    found: list[dict] = []
    token = ""
    for _ in range(10):  # pages of 1000; one is plenty
        params = {"pageSize": 1000}
        if token:
            params["pageToken"] = token
        try:
            resp = client.get(f"{API_BASE}/models", params=params,
                              headers={"x-goog-api-key": api_key})
        except httpx.HTTPError as e:
            raise GeminiError(f"Gemini unreachable: {type(e).__name__}: {e}") from e
        if resp.status_code != 200:
            raise GeminiError(_explain(_ApiError.from_response(resp), ""))
        data = resp.json() or {}
        for m in data.get("models") or []:
            if "generateContent" not in (m.get("supportedGenerationMethods") or []):
                continue
            model_id = str(m.get("name", "")).removeprefix("models/")
            if not model_id.startswith("gemini") or _NOT_TEXT.search(model_id):
                continue
            found.append({
                "id": model_id,
                "name": m.get("displayName") or model_id,
                "input_tokens": m.get("inputTokenLimit"),
                "output_tokens": m.get("outputTokenLimit"),
                "thinking": bool(m.get("thinking")),
                "preview": "preview" in model_id or "exp" in model_id,
            })
        token = data.get("nextPageToken") or ""
        if not token:
            break
    found.sort(key=_model_rank)
    return found


def _version(model_id: str) -> tuple[float, ...]:
    m = re.match(r"gemini-(\d+(?:\.\d+)?)", model_id)
    return (float(m.group(1)),) if m else (0.0,)


def _model_rank(m: dict) -> tuple:
    """Suggested first: newest stable Flash, then Flash-Lite, then the rest."""
    mid = m["id"]
    if re.fullmatch(r"gemini-[\d.]+-flash", mid):
        family = 0
    elif re.fullmatch(r"gemini-[\d.]+-flash-lite", mid):
        family = 1
    elif m["preview"] or mid.endswith("-latest"):
        family = 3
    else:
        family = 2
    return (family, tuple(-v for v in _version(mid)), mid)
