import { test } from "node:test";
import assert from "node:assert/strict";

import { assetCounts, folderChoices, isHost, scanKindBlocked, targetLabel, treeRows } from "../src/design/assetsModel.js";

const ASSETS = [
  { id: 1, name: "VM UBUNTU", parent_id: null, target_list: [] },
  { id: 2, name: "FW", parent_id: null, target_list: [] },
  { id: 3, name: "Sophos", parent_id: 2, target_list: ["192.168.3.1"] },
  { id: 4, name: "ERP", parent_id: 1, target_list: ["192.168.3.20"] },
  { id: 5, name: "dmz", parent_id: 2, target_list: [] },
];

test("l'arbre range chaque asset sous son parent", () => {
  assert.deepEqual(treeRows(ASSETS).map(r => [r.asset.name, r.depth]), [
    ["FW", 0], ["dmz", 1], ["Sophos", 1], ["VM UBUNTU", 0], ["ERP", 1],
  ]);
});

test("un asset dont le parent n'existe plus remonte au premier niveau", () => {
  const rows = treeRows([{ id: 7, name: "orphelin", parent_id: 99 }, { id: 8, name: "A", parent_id: null }]);
  assert.deepEqual(rows.map(r => [r.asset.name, r.depth]), [["A", 0], ["orphelin", 0]]);
});

test("une boucle de parents ne fait pas disparaître d'asset", () => {
  const rows = treeRows([{ id: 1, name: "a", parent_id: 2 }, { id: 2, name: "b", parent_id: 1 }]);
  assert.equal(rows.length, 2);
});

test("un hôte n'est pas un dossier où ajouter des hôtes", () => {
  assert.equal(isHost(ASSETS[2]), true);
  assert.equal(isHost(ASSETS[0]), false);
  assert.deepEqual(folderChoices(ASSETS), [
    { id: 2, label: "FW" }, { id: 5, label: "FW / dmz" }, { id: 1, label: "VM UBUNTU" },
  ]);
});

test("les compteurs séparent dossiers, sous-dossiers et hôtes", () => {
  assert.deepEqual(assetCounts(ASSETS), { folders: 2, subFolders: 1, hosts: 2 });
});

test("une cible s'affiche sous son alias", () => {
  assert.equal(targetLabel({ target: "10.0.0.1", name: "ERP" }), "ERP (10.0.0.1)");
  assert.equal(targetLabel({ target: "10.0.0.1", name: null }), "10.0.0.1");
});

test("sans sonde en ligne, les scans réseau et IoT sont grisés, pas les autres", () => {
  const sansSonde = { available: false, reason: "no_probe" };

  assert.deepEqual(["network", "iot", "web", "api", "cloud"].map(k => scanKindBlocked(k, sansSonde)),
                   [true, true, false, false, false]);
  assert.equal(scanKindBlocked("network", { available: true }), false);
  assert.equal(scanKindBlocked("network", null), false, "disponibilité inconnue : la plateforme tranche");
});

import { folderScanTargets, isUrlTarget, launchEach, launchSummary, scanAllTargetUsable } from "../src/design/assetsModel.js";

const TREE = [
  { id: 10, name: "Site", parent_id: null, target_list: ["10.0.0.1", "https://intranet.local"] },
  { id: 11, name: "Serveurs", parent_id: 10, target_list: [] },
  { id: 12, name: "web01", parent_id: 11, target_list: ["10.0.0.5"] },
  { id: 13, name: "ad01", parent_id: 11, target_list: ["10.0.0.4", "10.0.0.1"] },
  { id: 14, name: "Ailleurs", parent_id: null, target_list: ["172.16.0.1"] },
];

test("Scan all prend les cibles du dossier puis celles de ses sous-dossiers, à toute profondeur", () => {
  const own = [{ target: "10.0.0.1", name: "fw" }, { target: "https://intranet.local", name: null }];
  const rows = folderScanTargets(TREE[0], own, TREE);
  assert.deepEqual(rows.map(r => [r.target, r.assetId, r.folder]), [
    ["10.0.0.1", 10, null], ["https://intranet.local", 10, null],
    ["10.0.0.4", 13, "ad01"], ["10.0.0.5", 12, "web01"],
  ]);
  assert.equal(rows[0].name, "fw");
});

test("Scan all d'un sous-dossier ne prend ni son parent ni les autres dossiers", () => {
  const rows = folderScanTargets(TREE[2], [], TREE);
  assert.deepEqual(rows.map(r => r.target), ["10.0.0.5"]);
});

test("une boucle de parents ne fait pas tourner Scan all sans fin", () => {
  const loop = [{ id: 1, name: "a", parent_id: 2, target_list: ["1.1.1.1"] }, { id: 2, name: "b", parent_id: 1, target_list: ["2.2.2.2"] }];
  assert.deepEqual(folderScanTargets(loop[0], [], loop).map(r => r.target), ["1.1.1.1", "2.2.2.2"]);
});

test("un scan API ne prend que les cibles qui sont des URL", () => {
  assert.ok(isUrlTarget("https://api.example.com"));
  assert.ok(!isUrlTarget("10.0.0.1"));
  assert.ok(scanAllTargetUsable("network", "10.0.0.1"));
  assert.ok(scanAllTargetUsable("web", "10.0.0.1"));
  assert.ok(!scanAllTargetUsable("api", "10.0.0.1"));
  assert.ok(scanAllTargetUsable("api", "http://api.local:8080"));
});

test("un refus n'arrête pas le lancement des autres cibles", async () => {
  const progress = [];
  const result = await launchEach(
    [{ target: "a" }, { target: "b" }, { target: "c" }],
    async (item) => { if (item.target === "b") throw new Error("outside the allowed networks"); },
    (done, total) => progress.push(`${done}/${total}`),
  );
  assert.deepEqual(result.launched.map(i => i.target), ["a", "c"]);
  assert.deepEqual(result.failed, [{ item: { target: "b" }, error: "outside the allowed networks" }]);
  assert.deepEqual(progress, ["0/3", "1/3", "2/3", "3/3"]);
  assert.equal(launchSummary(result), "2 scans launched, 1 refused — b: outside the allowed networks");
});
