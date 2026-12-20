import { test } from "node:test";
import assert from "node:assert/strict";

import {
  GRACE_OPTIONS, deviceCounts, deviceName, eventLabel, isAlarmEvent, maskedSecret, nodeActions, nodeStatus, osLabel,
  sortedNodes,
} from "../src/design/osqueryModel.js";

test("chaque statut d'appareil a son libellé et sa couleur", () => {
  assert.deepEqual(nodeStatus("pending"), { label: "waiting for approval", pill: "queued" });
  assert.deepEqual(nodeStatus("active"), { label: "active", pill: "done" });
  assert.deepEqual(nodeStatus("blocked"), { label: "blocked", pill: "cancelled" });
  assert.equal(nodeStatus("bizarre").label, "bizarre");
});

test("les actions proposées suivent le statut de l'appareil", () => {
  assert.deepEqual(nodeActions("pending"), ["approve", "block"]);
  assert.deepEqual(nodeActions("active"), ["block"]);
  assert.deepEqual(nodeActions("blocked"), ["forget"]);
  assert.deepEqual(nodeActions("inconnu"), []);
});

test("les appareils en attente passent devant, puis par nom", () => {
  const tries = sortedNodes([
    { status: "blocked", hostname: "a" }, { status: "active", hostname: "zeta" }, { status: "active", hostname: "Alpha" },
    { status: "pending", hostname: "m" },
  ]);
  assert.deepEqual(tries.map(n => n.hostname), ["m", "Alpha", "zeta", "a"]);
  assert.deepEqual(sortedNodes(undefined), []);
});

test("un appareil sans nom est désigné par son identifiant", () => {
  assert.equal(deviceName({ hostname: "PC-01", host_identifier: "uuid" }), "PC-01");
  assert.equal(deviceName({ hostname: null, host_identifier: "uuid" }), "uuid");
  assert.equal(deviceName(null), "unnamed device");
});

test("le système affiché est le nom et la version, sinon la plateforme", () => {
  assert.equal(osLabel({ os_name: "Ubuntu", os_version: "24.04.1", platform: "ubuntu" }), "Ubuntu 24.04.1");
  assert.equal(osLabel({ platform: "darwin" }), "darwin");
  assert.equal(osLabel({}), "—");
});

test("l'historique se lit en clair, refus compris", () => {
  assert.equal(eventLabel({ kind: "enrolled", detail: "status=pending" }), "Enrolled, waiting for approval");
  assert.equal(eventLabel({ kind: "enrolled", detail: "status=active" }), "Enrolled");
  assert.equal(eventLabel({ kind: "re_enrolled", detail: "status=active" }), "Enrolled again");
  assert.equal(eventLabel({ kind: "refused", detail: "wrong_secret" }), "Refused: wrong enrollment secret");
  assert.equal(eventLabel({ kind: "refused", detail: "too_many_devices" }), "Refused: device limit reached");
  assert.equal(eventLabel({ kind: "forgotten", detail: "" }), "Forgotten (may enroll again)");
  assert.ok(isAlarmEvent({ kind: "refused" }) && !isAlarmEvent({ kind: "approved" }));
});

test("les compteurs valent zéro quand osquery n'est pas configuré", () => {
  assert.deepEqual(deviceCounts(undefined), { active: 0, pending: 0, blocked: 0 });
  assert.deepEqual(deviceCounts({ devices: { active: 3, pending: 1 } }), { active: 3, pending: 1, blocked: 0 });
});

test("le secret masqué n'en montre que les bords", () => {
  assert.equal(maskedSecret("abcdefghijklmnop"), "abcd••••••••••••mnop");
  assert.equal(maskedSecret("court"), "•••••");
  assert.equal(maskedSecret(null), "••••••••••••••••");
});

test("les délais de grâce restent dans ce que l'API accepte", () => {
  assert.ok(GRACE_OPTIONS.every(o => o.hours >= 0 && o.hours <= 168));
});
