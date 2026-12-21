// Requêtes en direct : choix des appareils, validation avant l'envoi,
// avancement et lecture des réponses.
import test from "node:test";
import assert from "node:assert/strict";
import {
  LIFETIMES, answerState, askBody, catalogGroups, deviceNote, filterRows, missing, outdatedNodes, progress, queryState,
  resultColumns, sortedDevices, systemOf, systemsText, targetOptions, targetText,
} from "../src/design/liveQueriesModel.js";

const PARC = [
  { id: 1, status: "active", platform: "windows", live_since: "2026-12-21T08:00:00Z" },
  { id: 2, status: "active", platform: "darwin", live_since: null },
  { id: 3, status: "active", platform: "ubuntu", live_since: null },
  { id: 4, status: "pending", platform: "windows", live_since: null },
  { id: 5, status: "active", platform: null, live_since: null },
];
const TROUVER = { id: "software_by_name", parameter: { label: "Application name contains" } };
const UPTIME = { id: "uptime", parameter: null };

test("le système se déduit de la plateforme annoncée par osquery", () => {
  assert.deepEqual(["windows", "darwin", "ubuntu", "rhel", null, ""].map(systemOf), ["windows", "macos", "linux", "linux", null, null]);
});

test("les cibles comptent les seuls appareils actifs", () => {
  assert.deepEqual(targetOptions(PARC).map(o => [o.id, o.count]), [["all", 4], ["windows", 1], ["macos", 1], ["linux", 1], ["devices", 4]]);
  assert.deepEqual(targetOptions(null).map(o => o.count), [0, 0, 0, 0, 0]);
});

test("les appareils actifs installés avant les requêtes en direct sont repérés", () => {
  assert.deepEqual(outdatedNodes(PARC).map(n => n.id), [2, 3, 5]);
});

test("le catalogue est groupé par catégorie, dans son ordre", () => {
  const groupes = catalogGroups([{ id: "a", category: "X" }, { id: "b", category: "Y" }, { id: "c", category: "X" }]);

  assert.deepEqual(groupes.map(g => [g.category, g.queries.map(q => q.id)]), [["X", ["a", "c"]], ["Y", ["b"]]]);
  assert.equal(systemsText({ linux: "…", windows: "…" }), "Windows, Linux");
});

test("ce qui manque est dit avant l'envoi", () => {
  const options = targetOptions(PARC.filter(n => n.platform !== "darwin"));
  const base = { mode: "catalog", query: UPTIME, value: "", sql: "", target: "all", nodeIds: [], options };

  assert.equal(missing(base), "");
  assert.equal(missing({ ...base, query: null }), "Choose a query");
  assert.match(missing({ ...base, query: TROUVER, value: "  " }), /a value is needed/);
  assert.equal(missing({ ...base, query: TROUVER, value: "openssl" }), "");
  assert.equal(missing({ ...base, target: "macos" }), "No active device matches this choice");
  assert.equal(missing({ ...base, target: "devices" }), "Choose at least one device");
  assert.equal(missing({ ...base, target: "devices", nodeIds: [1] }), "");
  assert.equal(missing({ ...base, mode: "sql", sql: " " }), "Write a query first");
  assert.equal(missing({ ...base, mode: "sql", query: null, sql: "select 1" }), "");
});

test("la demande ne contient que ce qui la concerne", () => {
  assert.deepEqual(askBody({ mode: "catalog", query: TROUVER, value: " openssl ", target: "linux", nodeIds: [1], minutes: 60 }),
    { catalog_id: "software_by_name", value: "openssl", target: "linux", minutes: 60 });
  assert.deepEqual(askBody({ mode: "catalog", query: UPTIME, value: "reste", target: "devices", nodeIds: [1, 3], minutes: 10 }),
    { catalog_id: "uptime", target: "devices", minutes: 10, node_ids: [1, 3] });
  assert.deepEqual(askBody({ mode: "sql", query: UPTIME, sql: "select 1", title: " Essai ", target: "all", minutes: 60 }),
    { sql: "select 1", title: "Essai", target: "all", minutes: 60 });
  assert.ok(LIFETIMES.every(l => l.minutes >= 5 && l.minutes <= 7 * 24 * 60));
});

test("l'avancement laisse de côté les appareils non concernés", () => {
  const p = progress({ devices_total: 10, counts: { answered: 3, failed: 1, waiting: 4, unsupported: 2 } });

  assert.deepEqual([p.asked, p.answered, p.percent, p.text], [8, 4, 50, "3 of 8 devices answered, 1 failed"]);
  assert.equal(progress({ devices_total: 1, counts: { no_answer: 1 } }).text, "0 of 1 device answered, 1 without answer");
  assert.equal(progress({ devices_total: 2, counts: { unsupported: 2 } }).percent, 0);
});

test("une requête est en cours, terminée ou annulée", () => {
  assert.equal(queryState({ open: true }).label, "in progress");
  assert.equal(queryState({ open: false }).label, "finished");
  assert.equal(queryState({ open: false, cancelled_at: "2026-12-21T08:00:00Z" }).label, "cancelled");
  assert.equal(targetText("macos"), "macOS devices");
});

test("les échecs et les silences passent en premier", () => {
  const tries = sortedDevices([
    { name: "b", state: "answered" }, { name: "A", state: "answered" }, { name: "c", state: "no_answer" },
    { name: "d", state: "failed" }, { name: "e", state: "unsupported" }, { name: "f", state: "sent" }]);

  assert.deepEqual(tries.map(d => d.name), ["d", "c", "f", "A", "b", "e"]);
  assert.equal(answerState("inconnu").label, "inconnu");
});

test("chaque appareil sans réponse a son explication", () => {
  const vu = "2026-12-21T08:00:00Z";

  assert.equal(deviceNote({ state: "failed", error: "no such table: x" }), "no such table: x");
  assert.match(deviceNote({ state: "waiting", live_since: null }), /installer/);
  assert.match(deviceNote({ state: "no_answer", live_since: null }), /installer/);
  assert.match(deviceNote({ state: "waiting", live_since: vu, connectivity: "online" }), /within a minute/);
  assert.match(deviceNote({ state: "waiting", live_since: vu, connectivity: "silent" }), /back in time/);
  assert.match(deviceNote({ state: "unsupported", system: "macos" }), /macOS/);
  assert.match(deviceNote({ state: "unsupported", system: "" }), /unknown/);
  assert.match(deviceNote({ state: "answered", truncated: true }), /first ones/);
  assert.equal(deviceNote({ state: "answered" }), "");
});

test("les colonnes des trois systèmes sont réunies et les lignes filtrées sur tous les mots", () => {
  const lignes = [{ device: "PC-1", values: { name: "OpenSSL", version: "3" } }, { device: "srv", values: { name: "openssl", path: "/usr" } }];

  assert.deepEqual(resultColumns(lignes), ["name", "version", "path"]);
  assert.deepEqual(filterRows(lignes, "openssl pc").map(l => l.device), ["PC-1"]);
  assert.equal(filterRows(lignes, "").length, 2);
});
