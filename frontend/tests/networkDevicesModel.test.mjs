import { test } from "node:test";
import assert from "node:assert/strict";

import { accessHelp, certificateHex, changeForm, FLEET_FILTERS, deviceState, filterFleet, fleetFigures, nextReadText, readingsStarted, changesSummary, checksByStatus, checkSummary, configurationSize, deviceBody, gapsText, gradeTone, identityLines, isTesting, keyToApprove, pastVersions, sshCredentials, uptimeText, withPrevious } from "../src/design/networkDevicesModel.js";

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
  assert.equal(deviceBody("x", { ...form, read_every_days: "7" }).read_every_days, 7);
  for (const ssh_port of ["", "0", "65536", "22a", "1.5", undefined]) {
    assert.throws(() => deviceBody("x", { ...form, ssh_port }), /^Error: Port:/);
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

const duParc = (plus = {}) => ({
  id: 1, name: "fw", target: "10.0.0.1", folder: "Réseau", vendor_label: "Fortinet", kind_label: "Firewall", has_credential: true,
  key_approved: true, read_every_days: null, next_read_at: null, configuration_score: null, exploited: false, support: null, cves: 0,
  findings: { critical: 0, high: 0, medium: 0, low: 0 }, check: { status: "done", outcome: "connected" },
  identity: { platform_label: "FortiOS (FortiGate)", version: "7.4.8", model: "FortiGate-60F" }, ...plus,
});

test("l'état d'un équipement ne dit rien quand tout va bien", () => {
  const dit = (plus) => { const { tone, text } = deviceState(duParc(plus)); return `${tone}: ${text}`; };
  assert.equal(dit({}), "ok: ");
  assert.equal(dit({ check: null }), "ok: ");
  assert.equal(dit({ check: { status: "queued", unattended: true } }), "wait: Waiting for the probe…");
  assert.equal(dit({ has_credential: false }), "warn: Choose a credential");
  assert.equal(dit({ key_approved: false, check: null }), "warn: Test the connection");
  assert.equal(dit({ key_approved: false, check: { status: "done", outcome: "host_key_unknown" } }), "warn: Approve its SSH key");
  assert.equal(dit({ check: { status: "done", outcome: "host_key_changed" } }), "err: Its SSH key changed");
  assert.equal(dit({ check: { status: "done", outcome: "auth_failed" } }), "err: Last attempt: sign-in refused");
  assert.equal(dit({ check: { status: "done", outcome: "connected", configuration_problem: "x" } }), "warn: Configuration not read");
});

test("le parc : les plus urgents d'abord, filtres et recherche", () => {
  const note = (grade) => ({ configuration_score: { grade, score: 1 } });
  const parc = [
    duParc({ id: 1, name: "a-sain", ...note("B") }), duParc({ id: 2, name: "b-faible", ...note("E") }),
    duParc({ id: 3, name: "c-exploité", exploited: true, findings: { critical: 1 } }),
    duParc({ id: 4, name: "d-ancien", support: "ended", findings: { high: 1 } }),
    duParc({ id: 5, name: "e-muet", identity: null, findings: null, check: { status: "done", outcome: "unreachable" } }),
  ];
  const ids = (options) => filterFleet(parc, options).map(d => d.id);
  assert.deepEqual(ids(), [3, 4, 5, 1, 2]);
  assert.deepEqual(ids({ filter: "attention" }), [3, 4, 5, 2]);
  assert.deepEqual(FLEET_FILTERS.slice(2).map(f => ids({ filter: f.id })), [[3], [4], [2], [5]]);
  assert.deepEqual(ids({ q: " 7.4.8 SAIN " }), [1]);
  assert.deepEqual(fleetFigures(parc), { total: 5, read: 4, exploited: 1, unsupported: 1, scored: 2, weak: 1 });
  assert.deepEqual(filterFleet(null), []);
});

test("la prochaine lecture et ce qui a été demandé", () => {
  const le = new Date("2026-12-22T12:00:00Z");
  assert.equal(nextReadText(duParc(), le), "Only when asked");
  assert.equal(nextReadText(duParc({ read_every_days: 1, next_read_at: "2026-12-22T11:00:00Z" }), le), "Now");
  assert.equal(nextReadText(duParc({ read_every_days: 1, next_read_at: "2026-12-22T11:00:00Z", key_approved: false }), le), "Once it can sign in");
  assert.match(nextReadText(duParc({ read_every_days: 7, next_read_at: "2026-12-29T12:00:00Z" }), le), /29/);
  assert.match(readingsStarted({ started: 1, skipped: [] }).text, /^1 device waiting/);
  assert.equal(readingsStarted({ started: 0, skipped: [{}] }).text, "No reading started.");
});

test("un pare-feu Sophos : certificat, port et compte", () => {
  const dit = (d) => { const { tone, text } = deviceState(duParc(d)); return `${tone}: ${text}`; };
  const api = { api: true, key_approved: false, check: { status: "done", outcome: "host_key_unknown", host_key: CLE } };
  assert.match(checkSummary(api).title, /certificate/);
  assert.equal(checkSummary(api).tone, "warn");
  assert.equal(dit(api), "warn: Approve its certificate");
  assert.equal(dit({ api: true, check: { status: "done", outcome: "not_ssh" } }), "err: Last attempt: no Sophos Firewall API on this port");
  assert.equal(dit({ api: true, check: { status: "done", outcome: "session_refused" } }), "err: Last attempt: API access refused");

  assert.equal(certificateHex({ type: "tls-certificate", fingerprint: "SHA256:AAH/EA" }), "00:01:FF:10");
  assert.equal(certificateHex({ type: "ssh-rsa", fingerprint: "SHA256:AAH/EA" }), null);

  const form = { vendor: "fortinet", kind: "firewall", ssh_port: 22 };
  const sophos = changeForm(form, "vendor", "sophos");
  assert.equal(sophos.ssh_port, 4444);
  assert.equal(changeForm(sophos, "kind", "switch").ssh_port, 22);
  assert.equal(changeForm({ ...form, ssh_port: "2222" }, "vendor", "sophos").ssh_port, "2222");
  assert.equal(changeForm(sophos, "ssh_port", "22").ssh_port, "22", "SSH reste un choix");
  assert.match(accessHelp(sophos), /^API/);
  assert.match(accessHelp({ ...sophos, ssh_port: "22" }), /“admin”/);
  assert.match(accessHelp(form), /read-only account/);
});
