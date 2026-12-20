// osquery agents of a client — pure helpers (no React, no fetch), tested under `node --test`.

// Device status from the API → label and the .status pill colour.
const STATUS = {
  active:  { label: "active",               pill: "done" },
  pending: { label: "waiting for approval", pill: "queued" },
  blocked: { label: "blocked",              pill: "cancelled" },
};
const STATUS_ORDER = ["pending", "active", "blocked"];

export function nodeStatus(status) {
  return STATUS[status] || { label: status || "unknown", pill: "queued" };
}

/** What an administrator may do with a device in this status. Forgetting
 * only applies to a blocked device: it may then enroll again as a new one. */
export function nodeActions(status) {
  if (status === "pending") return ["approve", "block"];
  if (status === "active") return ["block"];
  if (status === "blocked") return ["forget"];
  return [];
}

/** Waiting devices first (they need someone), then active, then blocked; by name. */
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
  too_many_devices: "device limit reached",
  retry: "busy, retried",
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
    case "forgotten":   return "Forgotten (may enroll again)";
    default:            return event?.kind || "—";
  }
}

export function isAlarmEvent(event) {
  return event?.kind === "refused" || event?.kind === "blocked";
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
  return { active: d.active || 0, pending: d.pending || 0, blocked: d.blocked || 0 };
}

/** The secret as shown before an administrator reveals it. */
export function maskedSecret(secret) {
  if (!secret) return "••••••••••••••••";
  return secret.length <= 8 ? "•".repeat(secret.length) : `${secret.slice(0, 4)}${"•".repeat(12)}${secret.slice(-4)}`;
}
