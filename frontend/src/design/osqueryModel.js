// osquery agents of a client — pure helpers (no React, no fetch), tested under `node --test`.

// Device status from the API → label and the .status pill colour.
const STATUS = {
  active:  { label: "active",               pill: "done" },
  pending: { label: "waiting for approval", pill: "queued" },
  blocked: { label: "blocked",              pill: "cancelled" },
  uninstalled: { label: "uninstalled",      pill: "cancelled" },
  trashed: { label: "in the trash",         pill: "cancelled" },
};
const STATUS_ORDER = ["pending", "active", "uninstalled", "blocked"];

export function nodeStatus(status) {
  return STATUS[status] || { label: status || "unknown", pill: "queued" };
}

/** What an administrator may do with a device in this status. */
export function nodeActions(status) {
  if (status === "pending") return ["approve", "block", "trash"];
  if (status === "active") return ["block", "trash"];
  if (status === "blocked" || status === "uninstalled") return ["trash"];
  if (status === "trashed") return ["restore", "forget"];
  return [];
}

/** What a device in the trash becomes, in plain words. */
export function trashNote(node) {
  const trash = node?.trash;
  if (!trash) return { text: "", tone: "muted" };
  if (trash.still_installed)
    return { text: "osquery is still installed on it and is refused: uninstall it, or restore the device", tone: "bad" };
  const gone = node.uninstalled_at ? "osquery was uninstalled. " : "";
  if (trash.was === "blocked") return { text: `${gone}Blocked: kept here until you delete it`, tone: "muted" };
  if (!trash.deleted_at) return { text: `${gone}Kept here until you delete it`, tone: "muted" };
  return { text: `${gone}Deleted for good on ${new Date(trash.deleted_at).toLocaleDateString()}`, tone: "muted" };
}

/** Waiting devices first (they need someone), then active, uninstalled, blocked; by name. */
export function sortedNodes(nodes) {
  const rank = s => { const i = STATUS_ORDER.indexOf(s); return i < 0 ? STATUS_ORDER.length : i; };
  return [...(nodes || [])].sort((a, b) =>
    rank(a.status) - rank(b.status) || deviceName(a).localeCompare(deviceName(b), undefined, { sensitivity: "base" }));
}

export function deviceName(node) {
  return (node && (node.hostname || node.host_identifier)) || "unnamed device";
}

/** "Microsoft Windows 11 Pro 10.0.26100", or the platform when the OS was not reported. */
export function osLabel(node) {
  const name = [node?.os_name, node?.os_version].filter(Boolean).join(" ");
  return name || node?.platform || "—";
}

const REFUSALS = {
  wrong_secret: "wrong enrollment secret",
  no_identifier: "no host identifier",
  blocked: "device is blocked",
  in_trash: "device is in the trash",
  too_many_devices: "device limit reached",
  retry: "busy, retried",
};

// Where an automatic update stopped (app.osquery.updater).
const UPDATE_FAILURES = {
  download:  "the package could not be downloaded",
  digest:    "the package did not match its SHA-256, nothing was installed",
  signature: "the package was not signed by osquery, nothing was installed",
  install:   "the package could not be installed",
  start:     "osquery was installed but did not start",
  silent:    "osquery no longer answers since the update",
};

/** One line of the devices' history. */
export function eventLabel(event) {
  const status = (event?.detail || "").match(/^status=(\w+)/)?.[1];
  switch (event?.kind) {
    case "enrolled":    return status === "pending" ? "Enrolled, waiting for approval" : "Enrolled";
    case "re_enrolled": return status === "pending" ? "Enrolled again, waiting for approval" : "Enrolled again";
    case "refused":     return `Refused: ${REFUSALS[event.detail] || event.detail || "unknown reason"}`;
    case "approved":    return "Approved";
    case "blocked":     return "Blocked";
    case "uninstalled": return event.detail === "program" ? "osquery was removed from the device" : "osquery uninstalled";
    case "trashed":     return "Put in the trash";
    case "restored":    return "Restored from the trash";
    case "forgotten":   return "Deleted for good (may enroll again)";
    case "trash_expired": return `${event.detail || "Device"} deleted for good after its time in the trash`;
    case "version_released": return `osquery ${versionOf(event)} was released`;
    case "version_offered":  return `osquery ${versionOf(event)} can be installed`;
    case "agent_updated": return `osquery updated to ${event.detail}`;
    case "agent_update_failed": {
      const [version, reason] = (event.detail || "").split(" ");
      return `Update to osquery ${version} failed: ${UPDATE_FAILURES[reason] || reason || "unknown reason"}`;
    }
    case "update_asked":    return "Asked to update now";
    case "rollout_stopped": return `Updates to osquery ${versionOf(event)} stopped after failures`;
    case "rollout_resumed": return `Updates to osquery ${versionOf(event)} resumed`;
    case "rollout_opened":  return `Updates to osquery ${versionOf(event)} opened to every device`;
    default:            return event?.kind || "—";
  }
}

const versionOf = event => (event.detail || "").split(" ")[0];

export function isAlarmEvent(event) {
  return ["refused", "blocked", "agent_update_failed", "rollout_stopped"].includes(event?.kind);
}

// How long the replaced secret is still accepted, for installers not yet redeployed.
export const GRACE_OPTIONS = [
  { hours: 0,   label: "Stop it now" },
  { hours: 24,  label: "1 day" },
  { hours: 72,  label: "3 days" },
  { hours: 168, label: "7 days" },
];

export function deviceCounts(settings) {
  const d = settings?.devices || {};
  return { active: d.active || 0, pending: d.pending || 0, blocked: d.blocked || 0, uninstalled: d.uninstalled || 0, trashed: d.trashed || 0 };
}

/** The secret as shown before an administrator reveals it. */
export function maskedSecret(secret) {
  if (!secret) return "••••••••••••••••";
  return secret.length <= 8 ? "•".repeat(secret.length) : `${secret.slice(0, 4)}${"•".repeat(12)}${secret.slice(-4)}`;
}

// ── Collected data (phase 1) ────────────────────────────────────────────────

const CONNECTIVITY = {
  online: { label: "online", pill: "done" },
  silent: { label: "silent", pill: "failed" },
  never:  { label: "never seen", pill: "queued" },
};

/** Online or silent, for an active device; the approval status says the rest. */
export function connectivityPill(node) {
  if (node?.status !== "active") return null;
  return CONNECTIVITY[node.connectivity] || CONNECTIVITY.never;
}

const ENCRYPTION = {
  encrypted:     { label: "Encrypted",     tone: "ok" },
  not_encrypted: { label: "Not encrypted", tone: "bad" },
  unknown:       { label: "Unknown",       tone: "muted" },
};

export function encryptionLabel(value) {
  return ENCRYPTION[value] || { label: "—", tone: "muted" };
}

/** "Windows 11 Pro · build 26100.2605 (24H2)", "Ubuntu 24.04.1 LTS (noble)". */
export function buildLabel(node) {
  const parts = [];
  if (node?.os_build) parts.push(`build ${node.os_build}`);
  if (node?.os_release) parts.push(`(${node.os_release})`);
  return parts.join(" ");
}

/** Software whose name, version or vendor contains every word typed. */
export function filterItems(items, query) {
  const words = (query || "").toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return items || [];
  return (items || []).filter(item => {
    const text = Object.values(item).join(" ").toLowerCase();
    return words.every(w => text.includes(w));
  });
}

/** "93 deb packages", "212 Windows programs · 4 macOS apps". */
export function softwareSummary(items) {
  const counts = new Map();
  for (const item of items || []) counts.set(item.kind, (counts.get(item.kind) || 0) + 1);
  if (!counts.size) return "nothing collected yet";
  return [...counts].map(([kind, n]) => `${n} ${kind}${n > 1 ? "s" : ""}`).join(" · ");
}

// ── Installers (phase 2) ────────────────────────────────────────────────────

const SHARE_ROUTE = /^#\/osquery-download\/([A-Za-z0-9_-]{16,256})$/;

/** The token of a download link page ("#/osquery-download/<token>"), else null.
 * The token stays in the fragment: browsers never send it to a server. */
export function shareTokenFromHash(hash) {
  return (hash || "").match(SHARE_ROUTE)?.[1] || null;
}

export function formatSize(bytes) {
  if (!bytes) return "";
  return bytes >= 1024 * 1024 ? `${Math.round(bytes / (1024 * 1024))} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

const SYSTEMS = [["windows", "Windows"], ["macos", "macOS"], ["linux", "Linux"]];

/** The platforms by system, in a stable order, for the download buttons. */
export function platformGroups(platforms) {
  return SYSTEMS.map(([id, label]) => ({ id, label, platforms: (platforms || []).filter(p => p.system === id) }))
    .filter(group => group.platforms.length);
}

/** A platform's label inside its system's group: "Linux .deb (ARM64)" → ".deb ARM64". */
export function shortPlatformLabel(label) {
  const short = (label || "").replace(/^(Windows|macOS|Linux) ?/, "").replace(/[()]/g, "").trim();
  return short || label || "";
}

const LINK_STATES = {
  active:  { label: "active",  pill: "done" },
  expired: { label: "expired", pill: "cancelled" },
  revoked: { label: "revoked", pill: "failed" },
};

export function linkState(state) {
  return LINK_STATES[state] || { label: state || "unknown", pill: "queued" };
}

// How long a download link lasts (the API accepts 1 to 168 hours).
export const LINK_DURATIONS = [
  { hours: 24, label: "1 day" },
  { hours: 72, label: "3 days" },
  { hours: 168, label: "7 days" },
];

// How to open each single file. They are not signed: the systems warn first.
const SETUP_STEPS = {
  exe: { open: "Double-click it.", warning: "Windows warns about an unknown publisher: choose More info, then Run anyway." },
  pkg: { open: "Double-click it.", warning: "macOS refuses it at first: open System Settings > Privacy & Security, then choose Open Anyway." },
  deb: { open: "Open it with the software centre.", warning: "It installs within a minute, in the background." },
  rpm: { open: "Open it with the software centre.", warning: "It installs within a minute, in the background." },
};

/** What to do with the single files of a system: [open it, what the system says]. */
export function setupSteps(files) {
  const extension = (files || []).map(f => f.setup).find(Boolean);
  return SETUP_STEPS[extension] || null;
}

/** ".exe", or nothing when the label says it already; without the tool to make
 * the single file, the archive or script it falls back on. */
export function fileKind(file, fallback) {
  if (!file?.setup) return fallback;
  const extension = `.${file.setup}`;
  return (file.label || "").includes(extension) ? "" : extension;
}

/** How to run the installer of an archive on each system. */
export function installCommand(system) {
  if (system === "windows") return "powershell -ExecutionPolicy Bypass -File .\\install.ps1";
  return "sudo sh install.sh";
}

// ── Enrolled, not in the inventory yet ──────────────────────────────────────

const MISSING = { system: "system details", encryption: "disk encryption", software: "software" };

export function unlistedTitle(devices) {
  const n = devices?.length || 0;
  return `${n} enrolled device${n === 1 ? " is" : "s are"} not in this list yet`;
}

/** Why an enrolled device is not among the client's devices yet, in plain words. */
export function unlistedNote(device) {
  const awaited = (device?.missing || []).map(kind => MISSING[kind] || kind).join(", ");
  switch (device?.reason) {
    case "approval": return "waiting for an administrator to approve it, in Settings > osquery agents";
    case "silent":   return `went silent before sending everything${awaited ? ` (missing: ${awaited})` : ""}: it goes on when the device is back`;
    case "syncing":  return "everything was received: it joins the list at the next sync, within about ten minutes";
    case "manual":   return "everything was received, but this source is synced by hand: use Sources, then Sync now";
    case "collecting":
      return device.late
        ? `still missing after an hour: ${awaited}. Open its card to see whether osquery reports an error`
        : `first inventory on its way, usually a few minutes (missing: ${awaited})`;
    default: return "first inventory on its way";
  }
}

/** Whether someone has to act for this device to appear. */
export function unlistedNeedsAction(device) {
  return device?.reason === "approval" || device?.reason === "manual" || !!device?.late;
}

/** Those someone has to act for come first: the banner only shows a few. */
export function sortedUnlisted(devices) {
  return [...(devices || [])].sort((a, b) => unlistedNeedsAction(b) - unlistedNeedsAction(a));
}

// ── Agent versions ──────────────────────────────────────────────────────────

/** A device's osquery against the version its client chose: "5.23.1 → 5.24.1". */
export function agentLabel(node) {
  const version = node?.osquery_version;
  switch (node?.agent_state) {
    case "up_to_date": return { label: version, tone: "ok", hint: "up to date" };
    case "outdated":   return { label: `${version} → ${node.osquery_target}`, tone: "bad", hint: node.updater ? "behind" : `behind: run the osquery ${node.osquery_target} installer on it` };
    case "ahead":      return { label: version, tone: "muted", hint: `newer than ${node.osquery_target}, the version chosen for this client` };
    default:           return { label: version || "unknown", tone: "muted", hint: "version not reported yet" };
  }
}

/** Where the client's active agents stand, in one sentence, and whether some are behind. */
export function agentsSummary(settings) {
  const { up_to_date = 0, outdated = 0, ahead = 0, unknown = 0 } = settings?.agents || {};
  const total = up_to_date + outdated + ahead + unknown;
  const target = settings?.osquery_version;
  if (!total) return { behind: 0, text: "No active device yet." };
  const agents = `${total} agent${total === 1 ? "" : "s"}`;
  const unread = unknown ? ` ${unknown} did not report a version yet.` : "";
  if (outdated) return { behind: outdated, text: `${outdated} of ${agents} ${outdated === 1 ? "is" : "are"} behind osquery ${target}.${unread}` };
  if (unknown === total) return { behind: 0, text: `No version reported yet by ${agents}.` };
  return { behind: 0, text: unknown || ahead ? `No agent known to be behind osquery ${target}.${unread}` : `${total === 1 ? "The agent is" : `All ${agents} are`} up to date with osquery ${target}.` };
}

/** A newer version the platform offers and this client did not choose, or null. */
export function newerOffered(settings) {
  const newest = settings?.versions?.[0];
  return newest && settings.osquery_version && newest !== settings.osquery_version ? newest : null;
}

/** The newer osquery to tell the client about, whatever version it chose; null: none.
 * "offered": it can be chosen now; "released": only osquery published it so far. */
export function versionNotice(settings) {
  if (!settings?.configured || !settings.enabled) return null;
  const release = settings.new_release;
  const offered = newerOffered(settings);
  if (offered) return { kind: "offered", version: offered, title: `osquery ${offered} is available`,
                        text: `This client is set to osquery ${settings.osquery_version} and stays on it until an administrator changes it.` };
  if (release) return { kind: "released", version: release.version, title: `osquery ${release.version} was released`, url: release.url,
                        text: "It can be installed from here after a platform update that includes it." };
  return null;
}

export function outdatedNodes(nodes) {
  return (nodes || []).filter(n => n.status === "active" && n.agent_state === "outdated");
}

/** What a device's update program last did, in plain words. */
export function updaterLabel(node) {
  const updater = node?.updater;
  if (!updater) return { text: "not installed: run the current installer once", tone: "muted" };
  if (updater.silent) {
    const why = updater.check === "no-contact" ? "it could not reach the platform" : "run the current installer again on this device";
    return { text: `the update program ${updater.seen_at ? "stopped calling" : "never called"}, so no update can happen: ${why}`, tone: "bad", at: updater.seen_at };
  }
  if (node.updating) return { text: `updating to ${node.osquery_target}…`, tone: "ok" };
  if (node.update_asked) return { text: `asked to update to ${node.osquery_target}: at its next visit, within about 5 minutes while it is on`, tone: "ok" };
  if (updater.result && updater.result !== "updated")
    return { text: `update to ${updater.version} failed: ${UPDATE_FAILURES[updater.result] || updater.result}. Tried again once a day`, tone: "bad", at: updater.at };
  if (updater.check === "no-contact") return { text: "could not reach the platform", tone: "bad", at: updater.checked_at };
  if (updater.check === "no-downloader") return { text: "needs curl or wget on this machine", tone: "bad", at: updater.checked_at };
  if (updater.check === "bad-answer") return { text: "did not understand the platform's answer", tone: "bad", at: updater.checked_at };
  if (updater.result === "updated") return { text: `updated to ${updater.version}`, tone: "ok", at: updater.at };
  return { text: updater.checked_at ? "ready" : "installed, first check within a few minutes", tone: "ok", at: updater.checked_at };
}

/** What stands in the way of automatic updates for this client, one line each. */
export function updaterNotes(settings) {
  const { missing = 0, failed = 0 } = settings?.updaters || {};
  const notes = [];
  if (failed) notes.push(`The last update failed on ${failed} device${failed === 1 ? "" : "s"}: open ${failed === 1 ? "its card" : "their cards"} to see why.`);
  if (settings?.auto_update && missing) notes.push(`${missing} device${missing === 1 ? " does" : "s do"} not have the update program: run the current installer on ${missing === 1 ? "it" : "them"} once.`);
  return notes;
}

/** Whether an administrator can ask this device to update now. */
export function canUpdateNow(node) {
  return node?.status === "active" && node.agent_state === "outdated" && !!node.updater && !node.update_asked && !node.updating;
}

/** Where automatic updates stand, in plain words, and what an administrator
 * can do about it ("resume", "everyone" or nothing). Null: updated by hand. */
export function rolloutStatus(settings) {
  const r = settings?.rollout;
  if (!r) return null;
  const updating = r.in_progress ? ` ${r.in_progress} updating now.` : "";
  if (r.stage === "stopped")
    return { tone: "bad", action: "resume", text: `Stopped: osquery ${r.version} failed on ${count(r.failures.length)}. No other device updates until you resume.` };
  if (!r.behind) return { tone: "ok", action: null, text: `Every device within reach of updates runs osquery ${r.version}.` };
  if (r.stage === "pilots") {
    if (!r.pilots) return { tone: "bad", action: "everyone", text: "Waiting for a pilot, and none is left: choose one, or update every device." };
    const next = r.opens_at ? ` The others follow after ${new Date(r.opens_at).toLocaleString()} if all goes well.`
                            : " The others follow a day after the first one succeeds.";
    return { tone: "ok", action: "everyone", text: `Pilots first: ${r.pilots_updated} of ${r.pilots} updated.${updating}${next}` };
  }
  return { tone: "ok", action: null, text: `${count(r.behind)} left to update, at most ${r.at_once} at a time.${updating} Each one updates at its next visit, while it is on.` };
}

const count = n => `${n} device${n === 1 ? "" : "s"}`;

/** The devices a rollout failed on: "PC-12: osquery no longer answers since the update". */
export function rolloutFailures(settings) {
  return (settings?.rollout?.failures || []).map(f => ({ id: f.node_id, at: f.at, text: `${f.name}: ${UPDATE_FAILURES[f.reason] || f.reason}` }));
}
