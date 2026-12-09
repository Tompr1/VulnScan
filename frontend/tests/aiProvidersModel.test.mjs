// Run with: node --test tests/   (from frontend/)
import { test } from "node:test";
import assert from "node:assert/strict";

import { geminiExtra, modelOptionLabel, paceNote, tierLabel } from "../src/design/aiProvidersModel.js";

test("le palier ne s'affiche que pour Gemini", () => {
  assert.equal(tierLabel({ provider_type: "openai" }), null);
  assert.equal(tierLabel({ free_tier: true, rpm: 5 }), "Free tier · 5 req/min");
  assert.equal(tierLabel({ free_tier: false, rpm: 300 }), "Paid");
});

test("l'espacement des appels se lit en secondes", () => {
  assert.equal(paceNote(5), "one request every 12 s");
  assert.equal(paceNote(7), "one request every 8.6 s");
  assert.equal(paceNote(0), "");
  assert.equal(paceNote("abc"), "");
});

test("les options envoyées sont vérifiées avant l'envoi", () => {
  assert.deepEqual(geminiExtra(true, "10"), { extra: { free_tier: true, rpm: 10 } });
  assert.deepEqual(geminiExtra(false, 300), { extra: { free_tier: false, rpm: 300 } });
  for (const bad of ["", "0", "1001", "2.5", "x"]) assert.ok(geminiExtra(true, bad).error, bad);
});

test("un modèle se présente avec son nom et ses particularités", () => {
  assert.equal(modelOptionLabel({ id: "gemini-2.5-flash", name: "Gemini 2.5 Flash", thinking: true }),
               "Gemini 2.5 Flash — gemini-2.5-flash (thinking)");
  assert.equal(modelOptionLabel({ id: "gemini-3-flash-preview", name: "gemini-3-flash-preview", preview: true }),
               "gemini-3-flash-preview (preview)");
});
