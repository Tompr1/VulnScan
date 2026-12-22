import { test } from "node:test";
import assert from "node:assert/strict";

import {
  GRACE_OPTIONS, agentLabel, agentsSummary, newerOffered, outdatedNodes, deviceCounts, deviceName, eventLabel, isAlarmEvent, maskedSecret, nodeActions, nodeStatus, osLabel, fileKind, setupSteps, trashNote, versionNotice,
  sortedNodes, canUpdateNow, rolloutFailures, rolloutStatus, sortedUnlisted, updaterLabel, updaterNotes, unlistedNeedsAction, unlistedNote, unlistedTitle,
} from "../src/design/osqueryModel.js";

test("chaque statut d'appareil a son libellé et sa couleur", () => {
  assert.deepEqual(nodeStatus("pending"), { label: "waiting for approval", pill: "queued" });
  assert.deepEqual(nodeStatus("active"), { label: "active", pill: "done" });
  assert.deepEqual(nodeStatus("blocked"), { label: "blocked", pill: "cancelled" });
  assert.equal(nodeStatus("bizarre").label, "bizarre");
});

test("les actions proposées suivent le statut de l'appareil", () => {
  assert.deepEqual(nodeActions("pending"), ["approve", "block", "trash"]);
  assert.deepEqual(nodeActions("active"), ["block", "trash"]);
  assert.deepEqual(nodeActions("blocked"), ["trash"]);
  assert.deepEqual(nodeActions("uninstalled"), ["trash"]);
  assert.deepEqual(nodeActions("trashed"), ["restore", "forget"]);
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
  assert.equal(eventLabel({ kind: "forgotten", detail: "" }), "Deleted for good (may enroll again)");
  assert.ok(isAlarmEvent({ kind: "refused" }) && !isAlarmEvent({ kind: "approved" }));
});

test("les compteurs valent zéro quand osquery n'est pas configuré", () => {
  assert.deepEqual(deviceCounts(undefined), { active: 0, pending: 0, blocked: 0, uninstalled: 0, trashed: 0 });
  assert.deepEqual(deviceCounts({ devices: { active: 3, pending: 1, trashed: 2 } }), { active: 3, pending: 1, blocked: 0, uninstalled: 0, trashed: 2 });
});

test("le secret masqué n'en montre que les bords", () => {
  assert.equal(maskedSecret("abcdefghijklmnop"), "abcd••••••••••••mnop");
  assert.equal(maskedSecret("court"), "•••••");
  assert.equal(maskedSecret(null), "••••••••••••••••");
});

test("les délais de grâce restent dans ce que l'API accepte", () => {
  assert.ok(GRACE_OPTIONS.every(o => o.hours >= 0 && o.hours <= 168));
});

import { buildLabel, connectivityPill, encryptionLabel, filterItems, softwareSummary } from "../src/design/osqueryModel.js";

test("en ligne ou silencieux ne concerne que les appareils actifs", () => {
  assert.deepEqual(connectivityPill({ status: "active", connectivity: "online" }), { label: "online", pill: "done" });
  assert.deepEqual(connectivityPill({ status: "active", connectivity: "silent" }), { label: "silent", pill: "failed" });
  assert.equal(connectivityPill({ status: "pending", connectivity: "online" }), null);
  assert.equal(connectivityPill({ status: "active" }).label, "never seen");
});

test("le chiffrement du disque se lit en clair", () => {
  assert.equal(encryptionLabel("encrypted").label, "Encrypted");
  assert.equal(encryptionLabel("not_encrypted").tone, "bad");
  assert.equal(encryptionLabel(null).label, "—");
});

test("le build et la version de diffusion du système", () => {
  assert.equal(buildLabel({ os_build: "26100.2605", os_release: "24H2" }), "build 26100.2605 (24H2)");
  assert.equal(buildLabel({ os_release: "noble" }), "(noble)");
  assert.equal(buildLabel({}), "");
});

test("la recherche de logiciels demande chaque mot tapé", () => {
  const liste = [
    { kind: "deb package", name: "openssl", version: "3.0.13", vendor: "Ubuntu" },
    { kind: "deb package", name: "libssl3", version: "3.0.13", vendor: "Ubuntu" },
    { kind: "Windows program", name: "7-Zip", version: "24.08", vendor: "Igor Pavlov" },
  ];
  assert.deepEqual(filterItems(liste, "ssl 3.0").map(i => i.name), ["openssl", "libssl3"]);
  assert.deepEqual(filterItems(liste, "  PAVLOV ").map(i => i.name), ["7-Zip"]);
  assert.equal(filterItems(liste, "").length, 3);
  assert.deepEqual(filterItems(undefined, "x"), []);
});

test("le résumé des logiciels compte par sorte", () => {
  assert.equal(softwareSummary([{ kind: "deb package" }, { kind: "deb package" }, { kind: "macOS app" }]),
               "2 deb packages · 1 macOS app");
  assert.equal(softwareSummary([]), "nothing collected yet");
});

import { LINK_DURATIONS, formatSize, installCommand, linkState, platformGroups, shareTokenFromHash, shortPlatformLabel } from "../src/design/osqueryModel.js";

test("le jeton d'un lien se lit dans le fragment de l'adresse", () => {
  const jeton = "Ab-_0123456789abcdefXYZ";
  assert.equal(shareTokenFromHash(`#/osquery-download/${jeton}`), jeton);
  assert.equal(shareTokenFromHash("#/osquery-download/court"), null);
  assert.equal(shareTokenFromHash(`#/osquery-download/${jeton}/../x`), null);
  assert.equal(shareTokenFromHash("#/c/1/settings"), null);
  assert.equal(shareTokenFromHash(undefined), null);
});

test("les plateformes se regroupent par système", () => {
  const groupes = platformGroups([
    { id: "linux-deb-x64", system: "linux" }, { id: "macos", system: "macos" }, { id: "windows-x64", system: "windows" },
    { id: "linux-rpm-x64", system: "linux" },
  ]);
  assert.deepEqual(groupes.map(g => [g.label, g.platforms.map(p => p.id)]), [
    ["Windows", ["windows-x64"]], ["macOS", ["macos"]], ["Linux", ["linux-deb-x64", "linux-rpm-x64"]]]);
  assert.deepEqual(platformGroups(undefined), []);
});

test("tailles, états des liens et commandes d'installation", () => {
  assert.equal(formatSize(20844544), "20 MB");
  assert.equal(formatSize(1500), "1 KB");
  assert.deepEqual(linkState("revoked"), { label: "revoked", pill: "failed" });
  assert.equal(installCommand("linux"), "sudo sh install.sh");
  assert.match(installCommand("windows"), /install\.ps1$/);
  assert.ok(LINK_DURATIONS.every(d => d.hours >= 1 && d.hours <= 168));
});

test("dans son groupe, une plateforme ne répète pas son système", () => {
  assert.equal(shortPlatformLabel("Linux .deb (ARM64)"), ".deb ARM64");
  assert.equal(shortPlatformLabel("macOS (Apple silicon and Intel)"), "Apple silicon and Intel");
  assert.equal(shortPlatformLabel("Windows"), "Windows");
});

test("le bandeau compte les appareils inscrits absents de la liste", () => {
  assert.equal(unlistedTitle([{}]), "1 enrolled device is not in this list yet");
  assert.equal(unlistedTitle([{}, {}]), "2 enrolled devices are not in this list yet");
});

test("chaque appareil absent dit ce qu'il attend", () => {
  assert.match(unlistedNote({ reason: "collecting", missing: ["encryption", "software"] }), /few minutes \(missing: disk encryption, software\)/);
  assert.match(unlistedNote({ reason: "collecting", missing: ["software"], late: true }), /after an hour: software/);
  assert.match(unlistedNote({ reason: "silent", missing: ["software"] }), /missing: software/);
  assert.doesNotMatch(unlistedNote({ reason: "silent", missing: [] }), /missing/);
  assert.match(unlistedNote({ reason: "approval" }), /approve/);
  assert.match(unlistedNote({ reason: "syncing" }), /next sync/);
  assert.match(unlistedNote({ reason: "manual" }), /Sync now/);
  assert.ok(unlistedNote({ reason: "nouveau" }));
});

test("seuls les appareils qui demandent une action sont mis en avant", () => {
  const actions = ["approval", "manual", "collecting", "silent", "syncing"].filter(reason => unlistedNeedsAction({ reason }));
  assert.deepEqual(actions, ["approval", "manual"]);
  assert.ok(unlistedNeedsAction({ reason: "collecting", late: true }));
});

test("un appareil qui demande une action passe devant les autres, sans changer leur ordre", () => {
  const devices = [{ node_id: 1, reason: "syncing" }, { node_id: 2, reason: "collecting" }, { node_id: 3, reason: "approval" }];
  assert.deepEqual(sortedUnlisted(devices).map(d => d.node_id), [3, 1, 2]);
  assert.equal(devices[0].node_id, 1);
});

test("la version de l'agent dit s'il est en retard, et sur quoi", () => {
  const agent = (agent_state, osquery_version) => agentLabel({ agent_state, osquery_version, osquery_target: "5.24.1" });
  assert.deepEqual([agent("up_to_date", "5.24.1").label, agent("up_to_date", "5.24.1").tone], ["5.24.1", "ok"]);
  assert.deepEqual([agent("outdated", "5.23.1").label, agent("outdated", "5.23.1").tone], ["5.23.1 → 5.24.1", "bad"]);
  assert.deepEqual([agent("ahead", "5.25.0").label, agent("ahead", "5.25.0").tone], ["5.25.0", "muted"]);
  assert.equal(agent("unknown", null).label, "unknown");
  assert.equal(agentLabel(null).label, "unknown");
});

test("le résumé des agents compte ceux qui sont en retard", () => {
  const resume = agents => agentsSummary({ osquery_version: "5.24.1", agents });
  assert.deepEqual(resume({ up_to_date: 3, outdated: 2, unknown: 1 }), { behind: 2, text: "2 of 6 agents are behind osquery 5.24.1. 1 did not report a version yet." });
  assert.equal(resume({ outdated: 1 }).text, "1 of 1 agent is behind osquery 5.24.1.");
  assert.equal(resume({ up_to_date: 4 }).text, "All 4 agents are up to date with osquery 5.24.1.");
  assert.equal(resume({ up_to_date: 1 }).text, "The agent is up to date with osquery 5.24.1.");
  assert.equal(resume({ unknown: 2 }).text, "No version reported yet by 2 agents.");
  assert.doesNotMatch(resume({ up_to_date: 1, unknown: 1 }).text, /up to date/);
  assert.equal(resume({ up_to_date: 1, ahead: 1 }).text, "No agent known to be behind osquery 5.24.1.");
  assert.deepEqual(resume({}), { behind: 0, text: "No active device yet." });
  assert.equal(agentsSummary(null).behind, 0);
});

test("un client resté sur une version plus ancienne est prévenu", () => {
  const versions = ["5.24.1", "5.23.1"];
  assert.equal(newerOffered({ versions, osquery_version: "5.23.1" }), "5.24.1");
  assert.equal(newerOffered({ versions, osquery_version: "5.24.1" }), null);
  assert.equal(newerOffered(null), null);
});

test("seuls les appareils actifs en retard sont à mettre à jour", () => {
  const nodes = [{ id: 1, status: "active", agent_state: "outdated" }, { id: 2, status: "blocked", agent_state: "outdated" }, { id: 3, status: "active", agent_state: "up_to_date" }];
  assert.deepEqual(outdatedNodes(nodes).map(n => n.id), [1]);
});

test("la fiche dit où en est le programme de mise à jour", () => {
  const dire = updater => updaterLabel({ updater });
  assert.match(dire(null).text, /not installed/);
  assert.deepEqual(dire({ check: "ok", checked_at: "2026-12-21T10:00:00Z", result: null }), { text: "ready", tone: "ok", at: "2026-12-21T10:00:00Z" });
  assert.match(dire({ check: null, checked_at: null, result: null }).text, /first check/);
  assert.equal(dire({ check: "ok", result: "updated", version: "5.24.1", at: "x" }).text, "updated to 5.24.1");
  assert.match(dire({ check: "ok", result: "signature", version: "5.24.1", at: "x" }).text, /failed: the package was not signed by osquery/);
  assert.equal(dire({ check: "no-contact", result: "updated", version: "5.24.1" }).tone, "bad");
  assert.equal(dire({ check: "bad-answer", result: null }).tone, "bad");
  assert.match(dire({ check: "no-downloader", result: null }).text, /curl or wget/);
});

test("le client est prévenu des échecs et des appareils sans programme", () => {
  assert.deepEqual(updaterNotes({ auto_update: false, updaters: { missing: 3, failed: 0 } }), []);
  assert.match(updaterNotes({ auto_update: true, updaters: { missing: 1, failed: 0 } })[0], /1 device does not have/);
  assert.match(updaterNotes({ auto_update: false, updaters: { missing: 0, failed: 2 } })[0], /failed on 2 devices/);
  assert.deepEqual(updaterNotes(null), []);
});

test("l'historique raconte les mises à jour de l'agent", () => {
  assert.equal(eventLabel({ kind: "agent_updated", detail: "5.24.1" }), "osquery updated to 5.24.1");
  const echec = { kind: "agent_update_failed", detail: "5.24.1 digest" };
  assert.match(eventLabel(echec), /5\.24\.1 failed: .*SHA-256/);
  assert.ok(isAlarmEvent(echec));
});

test("l'état du déploiement se lit en une phrase, avec le geste possible", () => {
  const dire = rollout => rolloutStatus({ rollout: { version: "5.24.1", behind: 4, at_once: 5, in_progress: 0, failures: [], pilots: 0, pilots_updated: 0, opens_at: null, ...rollout } });
  assert.equal(rolloutStatus({ rollout: null }), null);
  assert.equal(rolloutStatus(null), null);
  assert.match(dire({ stage: "everyone", in_progress: 2 }).text, /4 devices left to update, at most 5 at a time\. 2 updating now/);
  assert.equal(dire({ stage: "everyone" }).action, null);
  assert.match(dire({ stage: "everyone", behind: 0 }).text, /runs osquery 5\.24\.1/);
  const pilotes = dire({ stage: "pilots", pilots: 2, pilots_updated: 1, opens_at: "2026-12-22T08:00:00Z" });
  assert.match(pilotes.text, /1 of 2 updated.*others follow after/);
  assert.equal(pilotes.action, "everyone");
  assert.match(dire({ stage: "pilots", pilots: 2 }).text, /a day after the first one succeeds/);
  assert.equal(dire({ stage: "pilots", pilots: 0 }).tone, "bad");
  const arret = dire({ stage: "stopped", behind: 0, failures: [{}] });
  assert.deepEqual([arret.tone, arret.action], ["bad", "resume"]);
  assert.match(arret.text, /failed on 1 device\./);
});

test("les échecs nomment l'appareil et la raison", () => {
  const [f] = rolloutFailures({ rollout: { failures: [{ node_id: 3, name: "PC-3", reason: "silent", at: "x" }] } });
  assert.deepEqual(f, { id: 3, at: "x", text: "PC-3: osquery no longer answers since the update" });
  assert.deepEqual(rolloutFailures({ rollout: null }), []);
});

test("« Update now » n'est proposé qu'à un appareil en retard qui a le programme", () => {
  const node = { status: "active", agent_state: "outdated", updater: { check: "ok" } };
  assert.ok(canUpdateNow(node));
  for (const autre of [{ status: "blocked" }, { agent_state: "up_to_date" }, { updater: null }, { update_asked: true }, { updating: true }])
    assert.ok(!canUpdateNow({ ...node, ...autre }));
  assert.match(updaterLabel({ ...node, update_asked: true, osquery_target: "5.24.1" }).text, /asked to update to 5\.24\.1/);
  const muet = { ...node, update_asked: true, osquery_target: "5.24.1", updater: { check: null, silent: true, seen_at: null } };
  assert.match(updaterLabel(muet).text, /never called.*run the current installer again/);
  assert.equal(updaterLabel(muet).tone, "bad");
  assert.match(updaterLabel({ ...muet, updater: { check: "no-contact", silent: true, seen_at: "2026-12-21T10:00:00Z" } }).text, /stopped calling.*could not reach/);
  assert.match(updaterLabel({ ...node, updating: true, osquery_target: "5.24.1" }).text, /updating to 5\.24\.1/);
});

test("l'historique raconte le déploiement", () => {
  assert.equal(eventLabel({ kind: "rollout_stopped", detail: "5.24.1" }), "Updates to osquery 5.24.1 stopped after failures");
  assert.equal(eventLabel({ kind: "rollout_resumed", detail: "5.24.1 user=1" }), "Updates to osquery 5.24.1 resumed");
  assert.equal(eventLabel({ kind: "rollout_opened", detail: "5.24.1" }), "Updates to osquery 5.24.1 opened to every device");
  assert.ok(isAlarmEvent({ kind: "rollout_stopped" }) && !isAlarmEvent({ kind: "rollout_opened" }));
});

test("un client resté sur une autre version est prévenu de la nouvelle", () => {
  const client = { configured: true, enabled: true, versions: ["5.25.0", "5.24.1"], osquery_version: "5.24.1" };
  const publiee = { version: "5.26.0", url: "https://github.com/osquery/osquery/releases/tag/5.26.0" };

  assert.deepEqual([versionNotice(client).kind, versionNotice(client).version], ["offered", "5.25.0"]);
  assert.match(versionNotice(client).text, /set to osquery 5\.24\.1/);
  assert.equal(versionNotice({ ...client, osquery_version: "5.25.0" }), null);
  assert.equal(versionNotice({ ...client, osquery_version: "5.25.0", new_release: publiee }).kind, "released");
  assert.equal(versionNotice({ ...client, enabled: false }), null);
  assert.equal(versionNotice({ configured: false }), null);
  assert.equal(versionNotice(null), null);
});

test("la corbeille dit ce qui va arriver à l'appareil", () => {
  const dans = trash => trashNote({ trash });

  assert.match(dans({ was: "active", still_installed: true, deleted_at: null }).text, /still installed/);
  assert.equal(dans({ was: "active", still_installed: true }).tone, "bad");
  assert.match(dans({ was: "active", deleted_at: "2027-01-20T10:00:00Z" }).text, /^Deleted for good on/);
  assert.match(dans({ was: "blocked", deleted_at: null }).text, /until you delete it/);
  assert.match(trashNote({ uninstalled_at: "2026-12-21T10:00:00Z", trash: { was: "active", deleted_at: null } }).text, /^osquery was uninstalled/);
  assert.equal(trashNote({}).text, "");
});

test("un fichier unique s'ouvre sans commande, avec l'avertissement du système", () => {
  assert.match(setupSteps([{ setup: "exe" }]).warning, /Run anyway/);
  assert.match(setupSteps([{ setup: "pkg" }]).warning, /Open Anyway/);
  assert.equal(setupSteps([{ setup: null }]), null);   // la plateforme ne sait pas le fabriquer : l'archive et sa commande
  assert.equal(setupSteps([]), null);
  assert.equal(fileKind({ setup: "deb", label: "Linux .deb (ARM64)" }, "archive"), "");
  assert.deepEqual([fileKind({ setup: "deb" }, "archive"), fileKind({ setup: null }, "archive")], [".deb", "archive"]);
});

test("l'historique nomme les départs et les nouvelles versions", () => {
  assert.equal(eventLabel({ kind: "uninstalled", detail: "script" }), "osquery uninstalled");
  assert.equal(eventLabel({ kind: "trash_expired", detail: "PC-1" }), "PC-1 deleted for good after its time in the trash");
  assert.equal(eventLabel({ kind: "version_offered", detail: "5.25.0 5.24.1" }), "osquery 5.25.0 can be installed");
  assert.equal(eventLabel({ kind: "refused", detail: "in_trash" }), "Refused: device is in the trash");
});
