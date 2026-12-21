// Run with: node --test tests/   (from frontend/)
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  ageText,
  compareDevices,
  compareIssues,
  describeChange,
  evidencePairs,
  filterBySeverity,
  platformLabel,
  ruleLabel,
  summarizeFleet,
} from "../src/design/inventoryModel.js";

const devices = [
  { name: "PC-B", highest_severity: "high", issue_count: 1 },
  { name: "PC-A", highest_severity: null, issue_count: 0 },
  { name: "PC-C", highest_severity: "critical", issue_count: 1 },
  { name: "PC-D", highest_severity: "high", issue_count: 4 },
  { name: "PC-E", highest_severity: "low", issue_count: 2 },
];

test("les appareils les plus exposés passent en premier", () => {
  assert.deepEqual([...devices].sort(compareDevices).map(d => d.name), ["PC-C", "PC-D", "PC-B", "PC-E", "PC-A"]);
});

test("le filtre de gravité garde les appareils dont le pire problème atteint le seuil", () => {
  assert.deepEqual(filterBySeverity(devices, "high").map(d => d.name), ["PC-B", "PC-C", "PC-D"]);
  assert.deepEqual(filterBySeverity(devices, "none").map(d => d.name), ["PC-A"]);
  assert.equal(filterBySeverity(devices, "").length, 5);
});

test("le résumé du parc compte les appareils exposés", () => {
  assert.deepEqual(summarizeFleet(devices), { total: 5, withIssues: 4, critical: 1, high: 2, issues: 8 });
});

test("les problèmes exploités passent avant les plus graves", () => {
  const issues = [
    { title: "high", severity: "high", risk_score: 8 },
    { title: "kev", severity: "medium", is_kev: true },
    { title: "crit", severity: "critical", risk_score: 9.5 },
    { title: "crit-plus", severity: "critical", risk_score: 9.9 },
  ];
  assert.deepEqual(issues.sort(compareIssues).map(i => i.title), ["kev", "crit-plus", "crit", "high"]);
});

test("chaque changement du journal a une phrase lisible", () => {
  assert.equal(describeChange({ kind: "app_updated", subject: "Google Chrome", before: "130.0", after: "131.0" }),
    "Google Chrome updated: 130.0 → 131.0");
  assert.equal(describeChange({ kind: "app_installed", subject: "7-Zip", after: null }), "7-Zip installed");
  assert.equal(describeChange({ kind: "device_enrolled", subject: "PC-04" }), "Device enrolled");
  assert.equal(describeChange({ kind: "nouveau", subject: "x" }), "nouveau: x");
});

test("la preuve d'un constat se lit en paires libellé / valeur", () => {
  assert.deepEqual(evidencePairs("Device: PC-04\nUser: j.martin@corp\nligne sans séparateur\nReference: 24.08 (fleet: 2)"), [
    ["Device", "PC-04"], ["User", "j.martin@corp"], ["Reference", "24.08 (fleet: 2)"],
  ]);
  assert.deepEqual(evidencePairs(null), []);
});

test("les libellés connus sont traduits, les inconnus restent visibles", () => {
  assert.equal(ruleLabel("os_unsupported"), "OS out of support");
  assert.equal(ruleLabel("future_rule"), "future_rule");
  assert.equal(platformLabel("ios"), "iOS / iPadOS");
  assert.equal(platformLabel(undefined), "—");
});

test("l'ancienneté d'une date est donnée en jours", () => {
  const now = new Date("2026-11-21T12:00:00Z");
  assert.equal(ageText("2026-11-21T08:00:00Z", now), "today");
  assert.equal(ageText("2026-11-20T08:00:00Z", now), "yesterday");
  assert.equal(ageText("2026-11-01T12:00:00Z", now), "20 days ago");
  assert.equal(ageText(null, now), "never");
});

import { appsNote, filterBySource, sourceLabel } from "../src/design/inventoryModel.js";

test("le filtre par source garde une machine connue des deux sources dans chacune", () => {
  const parc = [{ id: 1, sources: ["osquery", "intune"] }, { id: 2, sources: ["intune"] }, { id: 3, sources: ["osquery"] }, { id: 4 }];
  assert.deepEqual(filterBySource(parc, "intune").map(d => d.id), [1, 2]);
  assert.deepEqual(filterBySource(parc, "osquery").map(d => d.id), [1, 3]);
  assert.equal(filterBySource(parc, "").length, 4);
  assert.equal(sourceLabel("intune"), "Intune");
});

test("la liste des applications dit ce qui n'est pas vérifié ou pourquoi elle est vide", () => {
  assert.match(appsNote({ platform: "linux", sources: ["osquery"], apps: [{ cve_check: "none" }] }), /not checked/);
  assert.equal(appsNote({ platform: "linux", sources: ["osquery"], apps: [{ cve_check: "none" }, { cve_check: "distribution" }] }), "");
  assert.equal(appsNote({ platform: "windows", sources: ["osquery"], apps: [{}] }), "");
  assert.match(appsNote({ platform: "windows", sources: ["osquery"], apps: [] }), /osquery has not sent/);
  assert.match(appsNote({ platform: "ios", sources: ["intune"], apps: [] }), /Intune reports/);
});

import { cveCheckLabel, filterApps, isCveChecked } from "../src/design/inventoryModel.js";

test("une application que rien ne compare aux CVE est dite non vérifiée", () => {
  assert.equal(cveCheckLabel("nvd"), "Checked (NVD)");
  assert.equal(cveCheckLabel("distribution"), "Checked (distribution)");
  for (const inconnu of ["none", undefined, "autre"]) {
    assert.equal(cveCheckLabel(inconnu), "Not checked");
    assert.equal(isCveChecked({ cve_check: inconnu }), false);
  }
});

test("les applications se filtrent par texte et par état de vérification", () => {
  const apps = [{ name: "7-Zip", cve_check: "nvd" }, { name: "Outil maison", publisher: "Zip SARL", cve_check: "none" }, { name: "tar", cve_check: "distribution" }];
  assert.deepEqual(filterApps(apps, "", "").length, 3);
  assert.deepEqual(filterApps(apps, "", "checked").map(a => a.name), ["7-Zip", "tar"]);
  assert.deepEqual(filterApps(apps, " zip ", "unchecked").map(a => a.name), ["Outil maison"]);
});
