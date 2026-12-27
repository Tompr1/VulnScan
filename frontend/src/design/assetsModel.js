// Assets — pure helpers (no React, no fetch), tested under `node --test`.

// A child with a target is a host (an asset registered on a scan target), not a sub-folder.
export const isHost = (a) => (a.target_list || []).length > 0 && !!a.parent_id;

const byName = (a, b) => (a.name || "").localeCompare(b.name || "", undefined, { sensitivity: "base" });

// The tree view: each asset right under its parent, by name, with its depth.
// An asset whose parent is gone (or that loops) is shown at the top level.
export function treeRows(assets) {
  const ids = new Set(assets.map(a => a.id));
  const kids = new Map();
  for (const a of assets) {
    const parent = a.parent_id && ids.has(a.parent_id) && a.parent_id !== a.id ? a.parent_id : null;
    if (!kids.has(parent)) kids.set(parent, []);
    kids.get(parent).push(a);
  }
  const rows = [];
  const seen = new Set();
  const walk = (parent, depth) => {
    for (const a of (kids.get(parent) || []).slice().sort(byName)) {
      if (seen.has(a.id)) continue;
      seen.add(a.id);
      rows.push({ asset: a, depth });
      walk(a.id, depth + 1);
    }
  };
  walk(null, 0);
  // Parent loops never reach the top: show them anyway.
  for (const a of assets.slice().sort(byName)) {
    if (!seen.has(a.id)) { seen.add(a.id); rows.push({ asset: a, depth: 0 }); walk(a.id, 1); }
  }
  return rows;
}

// Folders a discovered host can be added to, with their path ("FW / Sophos").
export function folderChoices(assets) {
  const byId = new Map(assets.map(a => [a.id, a]));
  const path = (a) => {
    const names = [];
    const seen = new Set();
    for (let cur = a; cur && !seen.has(cur.id); cur = byId.get(cur.parent_id)) {
      seen.add(cur.id);
      names.unshift(cur.name);
    }
    return names.join(" / ");
  };
  return assets
    .filter(a => !isHost(a))
    .map(a => ({ id: a.id, label: path(a) }))
    .sort((a, b) => a.label.localeCompare(b.label, undefined, { sensitivity: "base" }));
}

// Counts for the Assets page header.
export function assetCounts(assets) {
  const top = assets.filter(a => !a.parent_id).length;
  const hosts = assets.filter(isHost).length;
  return { folders: top, subFolders: assets.length - top - hosts, hosts };
}

// How a target is shown: its alias first when it has one.
export const targetLabel = (t) => (t.name ? `${t.name} (${t.target})` : t.target);

// Scan kinds sent as internal scans: they run on the client's probe only.
export const NETWORK_SCAN_KINDS = ["network", "iot"];

/** Whether a scan kind cannot be launched now: a network scan while the
 * client has no probe online. Unknown availability blocks nothing (the
 * platform refuses the scan itself). */
export function scanKindBlocked(kind, availability) {
  return NETWORK_SCAN_KINDS.includes(kind) && availability?.available === false;
}

// ── "Scan all" of a folder ───────────────────────────────────────────────

const URL_TARGET = /^https?:\/\/\S+$/i;
export const isUrlTarget = (target) => URL_TARGET.test(target || "");

/** Whether a folder target can be sent as this scan kind: an API scan needs
 * a base URL; the other kinds take any target, as New scan does. */
export const scanAllTargetUsable = (kind, target) => kind !== "api" || isUrlTarget(target);

/** Every target a "Scan all" of `folder` launches: its own targets (rows of
 * /assets/<id>/targets), then those of its sub-folders and hosts at any
 * depth, by name. Each keeps the folder that holds it (`assetId`, and
 * `folder`: the sub-folder's name, null for the folder itself), so its scan
 * lands in that folder's history. A target listed twice keeps the first. */
export function folderScanTargets(folder, ownTargets, assets) {
  const out = [];
  const seen = new Set();
  const add = (target, name, asset) => {
    const t = (target || "").trim();
    if (!t || seen.has(t)) return;
    seen.add(t);
    out.push({ target: t, name: name || null, assetId: asset.id, folder: asset.id === folder.id ? null : asset.name });
  };
  for (const t of ownTargets || []) add(t.target, t.name, folder);
  for (const t of folder.target_list || []) add(t, null, folder);

  const kids = new Map();
  for (const a of assets || []) {
    if (!kids.has(a.parent_id)) kids.set(a.parent_id, []);
    kids.get(a.parent_id).push(a);
  }
  const visited = new Set([folder.id]);
  const walk = (parentId) => {
    for (const a of (kids.get(parentId) || []).slice().sort(byName)) {
      if (visited.has(a.id)) continue;
      visited.add(a.id);
      for (const t of a.target_list || []) add(t, null, a);
      walk(a.id);
    }
  };
  walk(folder.id);
  return out;
}

/** Launches `launch(item)` for each item, one after the other (the platform
 * checks and queues each scan on its own), and tells `onProgress(done,
 * total)`. One refusal does not stop the others. */
export async function launchEach(items, launch, onProgress = () => {}) {
  const launched = [];
  const failed = [];
  for (const [i, item] of items.entries()) {
    onProgress(i, items.length);
    try {
      await launch(item);
      launched.push(item);
    } catch (e) {
      failed.push({ item, error: e?.message || String(e) });
    }
  }
  onProgress(items.length, items.length);
  return { launched, failed };
}

/** One line for the dialog after a folder scan where some targets failed. */
export function launchSummary({ launched, failed }, noun = "scan") {
  const plural = (n) => `${n} ${noun}${n === 1 ? "" : "s"}`;
  const reasons = failed.map(f => `${f.item.target}: ${f.error}`).join(" · ");
  return `${plural(launched.length)} launched, ${failed.length} refused — ${reasons}`;
}

// ── One machine (a target) of a folder ───────────────────────────────────

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];

/** The trend of a machine: its last `limit` completed scans, oldest first,
 * from the scans of /assets/targets/overview (newest first). */
export function scanTrend(jobs, limit = 12) {
  const done = (jobs || []).filter(j => j.status === "done");
  // Version checks of a network device look at something else: side by side
  // with the scans, the bars would go up and down for no reason.
  const scans = done.filter(j => j.scan_type !== "network_device");
  return (scans.length ? scans : done)
    .slice(0, limit)
    .reverse()
    .map(j => ({ id: j.id, at: j.finished_at || j.created_at, counts: j.findings || {}, total: j.total || 0 }));
}

/** The scan type as people read it: "internal", "network device". */
export const scanTypeLabel = (type) => (type || "internal").replace(/_/g, " ");

/** "45 s", "3 min 20 s", "1 h 05"; "—" when unknown. */
export function formatDuration(seconds) {
  if (seconds == null || seconds < 0) return "—";
  const s = Math.round(seconds);
  if (s < 60) return `${s} s`;
  if (s < 3600) {
    const rest = s % 60;
    return rest ? `${Math.floor(s / 60)} min ${rest} s` : `${s / 60} min`;
  }
  return `${Math.floor(s / 3600)} h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}`;
}

/** How long ago, in words: "today", "1 day", "12 days", "3 months". */
export function age(iso, now = new Date()) {
  if (!iso) return "—";
  const days = Math.floor((now - new Date(iso)) / 86_400_000);
  if (days < 1) return "today";
  if (days < 60) return `${days} day${days === 1 ? "" : "s"}`;
  return `${Math.floor(days / 30)} months`;
}

/** Severity counts as shown on a scan row: the non-zero ones, worst first. */
export function severityParts(counts) {
  return SEVERITIES.filter(s => (counts?.[s] || 0) > 0).map(s => ({ severity: s, count: counts[s] }));
}
