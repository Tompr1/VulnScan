import { test } from "node:test";
import assert from "node:assert/strict";

import { changesSummary, checksByStatus, checkSummary, configurationSize, deviceBody, gapsText, gradeTone, identityLines, isTesting, keyToApprove, pastVersions, sshCredentials, uptimeText, withPrevious } from "../src/design/networkDevicesModel.js";

const CLE = { type: "ssh-ed25519", fingerprint: "SHA256:aaa" };
const AUTRE = { type: "ssh-ed25519", fingerprint: "SHA256:bbb" };
const appareil = (check, host_key = null) => ({ check, host_key });

test("l'état du test suit la sonde", () => {
  assert.equal(checkSummary(appareil(null)).tone, "idle");
  assert.match(checkSummary(appareil({ status: "queued" })).title, /Waiting/);
  assert.equal(isTesting(appareil({ status: "running" })), true);
  assert.equal(isTesting(appareil({ status: "done", outcome: "connected" })), false);
  assert.equal(checkSummary(appareil({ status: "done", outcome: "connected" })).tone, "ok");
  assert.equal(checkSummary(appareil({ status: "done", outcome: "nouveau" })).title, "nouveau");
});

test("on n'approuve qu'une clé vue et pas encore approuvée", () => {
  const vue = (outcome, host_key = CLE) => ({ status: "done", outcome, host_key });
  assert.deepEqual(keyToApprove(appareil(vue("host_key_unknown"))), CLE);
  assert.deepEqual(keyToApprove(appareil(vue("host_key_changed"), AUTRE)), CLE);
  assert.equal(keyToApprove(appareil(vue("host_key_unknown"), CLE)), null);
  assert.equal(keyToApprove(appareil(vue("connected"))), null);
  assert.equal(keyToApprove(appareil({ status: "queued", outcome: "host_key_unknown", host_key: CLE })), null);
  assert.equal(keyToApprove(null), null);
});

test("le formulaire donne le corps de la requête", () => {
  const form = { vendor: "fortinet", kind: "firewall", ssh_port: "2222", credential_id: "7" };
  assert.deepEqual(deviceBody("10.0.0.1", form),
                   { target: "10.0.0.1", vendor: "fortinet", kind: "firewall", ssh_port: 2222, credential_id: 7 });
  assert.equal(deviceBody("x", { ...form, credential_id: "" }).credential_id, null);
  for (const ssh_port of ["", "0", "65536", "22a", "1.5", undefined]) {
    assert.throws(() => deviceBody("x", { ...form, ssh_port }), /SSH port/);
  }
});

test("seuls les identifiants SSH sont proposés", () => {
  assert.deepEqual(sshCredentials([{ id: 1, kind: "ssh" }, { id: 2, kind: "web" }, { id: 3 }]).map(c => c.id), [1, 3]);
  assert.deepEqual(sshCredentials(null), []);
});

test("connecté sans avoir lu la version n'est pas un succès complet", () => {
  assert.equal(checkSummary(appareil({ status: "done", outcome: "connected", detail: "Signed in, but…" })).tone, "warn");
});

test("la durée de fonctionnement garde les deux plus grandes unités", () => {
  assert.equal(uptimeText(12 * 86400 + 3600 + 1800), "12 days 1 hour");
  assert.equal(uptimeText(120), "2 minutes");
  assert.equal(uptimeText(0), "Less than a minute");
  assert.equal(uptimeText(null), null);
});

test("ce qui n'a pas été lu reste visible comme tel", () => {
  const lignes = Object.fromEntries(identityLines({ platform_label: "FortiOS", version: "7.4.8", build: "2795", serial_number: null }));
  assert.equal(lignes.Version, "7.4.8 (build 2795)");
  assert.equal(lignes["Serial number"], null);
  assert.deepEqual(identityLines(null), []);
});

test("les versions précédentes, sans celle en place", () => {
  const v = (version, build = null) => ({ platform_label: "FortiOS", version, build, serial_number: "FGT1", first_read_at: "a", last_read_at: "b" });
  const versions = [v("7.4.9", "2829"), v("7.4.8", "2795"), v("7.4.7")];
  assert.deepEqual(pastVersions({ identity: {}, versions }).map(p => p.label), ["FortiOS 7.4.8 (build 2795)", "FortiOS 7.4.7"]);
  assert.equal(pastVersions({ identity: null, versions }).length, 3);
  assert.deepEqual(pastVersions({ identity: {}, versions: [v("7.4.9")] }), []);
  assert.deepEqual(pastVersions(null), []);
});

test("seul un administrateur envoie le choix de lire la configuration", () => {
  const form = { vendor: "fortinet", kind: "firewall", ssh_port: "22", credential_id: "", read_configuration: true };
  assert.equal(deviceBody("10.0.0.1", form, true).read_configuration, true);
  assert.equal("read_configuration" in deviceBody("10.0.0.1", form), false);
});

test("les configurations gardées et leurs différences", () => {
  assert.deepEqual(withPrevious([{ id: 9 }, { id: 4 }]).map(c => c.previous), [4, null]);
  assert.deepEqual(withPrevious(undefined), []);
  assert.equal(configurationSize({ lines: 412, masked: 1 }), "412 lines, 1 secret hidden");
  assert.equal(configurationSize({ lines: 1, masked: 0 }), "1 line, no secret found");
  assert.equal(changesSummary({ added: 1, removed: 0 }), "1 line added, 0 lines removed");
  assert.equal(changesSummary({ added: 0, removed: 0 }), "No difference");
});

test("la note et le diagnostic", () => {
  assert.deepEqual(["A", "B", "C", "D", "E", "F"].map(gradeTone), ["ok", "ok", "warn", "warn", "err", "err"]);
  assert.equal(gapsText({ gaps: 1 }), "1 gap");
  assert.equal(gapsText({ gaps: 0 }), "No gap found");
  const checks = [{ id: "a", status: "failed" }, { id: "b", status: "unknown" }, { id: "c", status: "failed" }];
  const tri = checksByStatus({ checks });
  assert.deepEqual([tri.failed.map(c => c.id), tri.unknown.map(c => c.id), tri.passed], [["a", "c"], ["b"], []]);
  assert.deepEqual(checksByStatus(null).failed, []);
});
