// Run with: node --test tests/   (from frontend/)
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  bodyFromForm, canLeaveStep, contextChips, criticalityLabel, formFromEntry, isEmptyBody, labelOf, looksLikeCidr,
  nextSteps, originText, slaFormFrom, slaFromForm, EXPOSURE, groupSuggestions, proposalText, refreshText, subjectsOf,
  canImport, importText, withColumn, glpiForm, glpiBody, glpiStatusText,
} from "../src/design/businessContextModel.js";

test("la criticité se lit en clair, avec le défaut signalé", () => {
  assert.equal(criticalityLabel(5), "Vital (5)");
  assert.equal(criticalityLabel(3, false), "Medium (3, default)");
  assert.equal(criticalityLabel(9), "—");
});

test("un libellé inconnu retombe sur la valeur", () => {
  assert.equal(labelOf(EXPOSURE, "internet"), "Internet-facing");
  assert.equal(labelOf(EXPOSURE, "dmz"), "dmz");
  assert.equal(labelOf(EXPOSURE, null), "—");
});

test("l'origine d'une valeur héritée se lit en une phrase", () => {
  const moi = { kind: "target", id: 7 };
  assert.equal(originText({ kind: "target", id: 7, source: "manual" }, moi), "set here");
  assert.equal(originText({ kind: "target", id: 7, source: "cmdb" }, moi), "set here by the cmdb");
  assert.equal(originText({ kind: "asset", id: 3, source: "manual", name: "ERP" }, moi), "from folder ERP");
  assert.equal(originText({ kind: "zone", id: 4, source: "cmdb", name: "DMZ (10.0.0.0/24)" }, moi),
    "from network zone DMZ (10.0.0.0/24) (cmdb)");
  assert.equal(originText({ kind: "asset", id: 3, source: "manual" }, moi), "from folder #3");
  assert.equal(originText(null, moi), "");
});

test("les pastilles ne montrent que ce qui est connu et utile", () => {
  assert.deepEqual(contextChips({ criticality: 3, criticality_known: false, exposure: "internal", environment: "production" }), []);
  assert.deepEqual(contextChips({ criticality: 5, criticality_known: true, exposure: "internet", environment: "test" }).map(c => [c.text, c.tone]), [
    ["Vital", "hot"], ["Internet", "hot"], ["Test", "plain"],
  ]);
  assert.deepEqual(contextChips({ criticality: 2, exposure: "isolated" }).map(c => c.text), ["Low", "Isolated"]);
  assert.deepEqual(contextChips(null), []);
});

test("le formulaire part de la saisie et n'envoie que ce qui est dit", () => {
  const form = formFromEntry({ criticality: 4, exposure: null, owner: "DSI" });
  assert.deepEqual(form, { criticality: 4, exposure: "", environment: "", business_service: "", owner: "DSI" });

  assert.deepEqual(bodyFromForm({ ...form, criticality: "5", business_service: "  ERP ", owner: "  " }), {
    criticality: 5, business_service: "ERP",
  });
  assert.ok(isEmptyBody(bodyFromForm(formFromEntry(null))));
});

test("les délais de l'asset ne gardent que des jours valides", () => {
  assert.deepEqual(slaFromForm({ P1: "1", P2: "", P3: "45", P4: "0" }), { P1: 1, P3: 45 });
  assert.deepEqual(slaFromForm({ P1: "1.5", P2: "abc", P3: "9999" }), null);
  assert.deepEqual(slaFormFrom({ P2: 3 }), { P1: "", P2: "3", P3: "", P4: "" });
  assert.deepEqual(slaFormFrom(null), { P1: "", P2: "", P3: "", P4: "" });
});

test("une plage réseau se reconnaît avant l'envoi", () => {
  for (const ok of ["10.1.0.0/16", "192.168.10.7", " 10.0.0.0/8 ", "2001:db8::/64"]) assert.ok(looksLikeCidr(ok), ok);
  for (const ko of ["dmz", "300.1.1.0/24", "10.0.0.0/33", "", "10.0.0"]) assert.ok(!looksLikeCidr(ko), ko);
});

test("l'assistant ne quitte la question CMDB qu'avec une réponse complète", () => {
  assert.equal(canLeaveStep("cmdb", { has_cmdb: null }), false);
  assert.equal(canLeaveStep("cmdb", { has_cmdb: true, cmdb_tool: null }), false);
  assert.equal(canLeaveStep("cmdb", { has_cmdb: true, cmdb_tool: "glpi" }), true);
  assert.equal(canLeaveStep("cmdb", { has_cmdb: false }), true);
  assert.equal(canLeaveStep("zones", {}), true);
});

test("le résumé dit quoi faire ensuite selon le profil", () => {
  const avecGlpi = nextSteps({ has_cmdb: true, cmdb_tool: "glpi" }, { services: 2, zones: 1 });
  assert.match(avecGlpi[0], /^Import its GLPI export \(CSV or Excel\)/);
  assert.equal(avecGlpi.length, 2);

  const sansCmdb = nextSteps({ has_cmdb: false }, { services: 0, zones: 0 });
  assert.match(sansCmdb[0], /suggests criticalities/);
  assert.equal(sansCmdb.length, 4);
});

test("les suggestions se rangent selon ce qu'il reste à faire", () => {
  const items = [
    { kind: "target", id: 1, status: "suggested", overridden: false },
    { kind: "device", id: 2, status: "suggested", overridden: true },
    { kind: "target", id: 3, status: "validated", overridden: false },
    { kind: "account", id: 4, status: "rejected", overridden: true },
  ];
  const g = groupSuggestions(items);
  assert.deepEqual([g.pending, g.overridden, g.applied, g.rejected].map(l => l.map(i => i.id)), [[1], [2], [3], [4]]);
  assert.deepEqual(groupSuggestions(undefined), { pending: [], applied: [], rejected: [], overridden: [] });
  assert.deepEqual(subjectsOf(items.slice(0, 2)), [{ kind: "target", id: 1 }, { kind: "device", id: 2 }]);
});

test("une proposition se lit en une ligne", () => {
  assert.equal(proposalText({ criticality: 5, exposure: "internet", environment: "test" }), "Vital (5) · Internet-facing · Test");
  assert.equal(proposalText({ exposure: "internet" }), "Internet-facing");
  assert.equal(proposalText({}), "—");
});

test("le résultat d'une relecture se lit en une phrase", () => {
  assert.equal(refreshText({ suggested: 2, applied: 1, removed: 0, findings_updated: 3 }),
    "Suggestions: 2 new to review, 1 applied. 3 open findings changed priority.");
  assert.equal(refreshText({ suggested: 0, applied: 0, removed: 1, findings_updated: 1 }),
    "Suggestions: 1 withdrawn. 1 open finding changed priority.");
  assert.equal(refreshText({ suggested: 0, applied: 0, removed: 0, unchanged: 4, findings_updated: 0 }),
    "Nothing new: the suggestions are up to date.");
});

test("un import a besoin d'une colonne pour reconnaître chaque élément", () => {
  assert.equal(canImport({ name: null, address: null, serial: null, criticality: 2 }), false);
  assert.equal(canImport({ address: 0 }), true);
  assert.equal(canImport({ serial: 0 }), true);
  assert.equal(canImport(null), false);
  assert.deepEqual(withColumn({ name: 0 }, "criticality", "3"), { name: 0, criticality: 3 });
  assert.deepEqual(withColumn({ name: 0 }, "name", ""), { name: null });
});

test("le résultat d'un import se lit en une phrase", () => {
  assert.equal(importText({ items: 4, matched_items: 3, findings_updated: 1, import: { skipped_count: 1 } }),
    "4 items imported, 3 recognized among what v0cday scans or manages, 1 row skipped. 1 open finding changed priority.");
  assert.equal(importText({ items: 1, matched_items: 0, findings_updated: 0, import: { skipped_count: 0 } }),
    "1 item imported, 0 recognized among what v0cday scans or manages.");
});

test("le formulaire GLPI part de la connexion enregistrée sans ses jetons", () => {
  assert.deepEqual(glpiForm(null), { url: "", user_token: "", app_token: "", entity_id: "",
    itemtypes: ["Computer", "NetworkEquipment"], sync_frequency: "daily" });
  assert.deepEqual(glpiForm({ url: "https://g.fr/apirest.php", entity_id: 0, itemtypes: ["Computer"], sync_frequency: "weekly" }),
    { url: "https://g.fr", user_token: "", app_token: "", entity_id: 0, itemtypes: ["Computer"], sync_frequency: "weekly" });
});

test("un jeton laissé vide n'est pas envoyé, sauf pour retirer l'App-Token", () => {
  const form = { url: " https://g.fr ", user_token: " ", app_token: "", entity_id: "3", itemtypes: ["Computer"], sync_frequency: "daily" };
  assert.deepEqual(glpiBody(form), { url: "https://g.fr", itemtypes: ["Computer"], entity_id: 3, sync_frequency: "daily" });
  assert.equal(glpiBody({ ...form, entity_id: "" }).entity_id, null);
  assert.equal(glpiBody(form, { removeAppToken: true }).app_token, "");
  const complet = glpiBody({ ...form, user_token: "u", app_token: "a" }, { mapping: { name: "Name" }, scale: "descending" });
  assert.deepEqual([complet.user_token, complet.app_token, complet.mapping, complet.scale], ["u", "a", { name: "Name" }, "descending"]);
});

test("l'état de la dernière synchro se lit en une ligne", () => {
  const now = new Date("2026-12-07T12:00:00Z");
  assert.equal(glpiStatusText({ last_sync_status: "queued" }, now), "Sync in progress…");
  assert.equal(glpiStatusText({ last_sync_at: null }, now), "Never synced yet.");
  assert.equal(glpiStatusText({ last_sync_status: "ok", last_sync_at: "2026-12-07T11:30:00Z", last_sync_message: "2 items read." }, now),
    "Synced 30 min ago: 2 items read.");
  assert.equal(glpiStatusText({ last_sync_status: "error", last_sync_at: "2026-12-06T09:00:00Z", last_sync_message: "Bad token." }, now),
    "Last sync failed 27 h ago: Bad token.");
  assert.equal(glpiStatusText({ last_sync_status: "ok", last_sync_at: "2026-12-01T12:00:00Z" }, now), "Synced 6 days ago.");
});
