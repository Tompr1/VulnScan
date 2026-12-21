// Live queries to a client's osquery devices — pure helpers (no React, no
// fetch), tested under `node --test`.

const SYSTEMS = [["windows", "Windows"], ["macos", "macOS"], ["linux", "Linux"]];

/** The system of a device, from osquery's platform ("windows", "darwin" or
 * the Linux distribution); null until the device said it. */
export function systemOf(platform) {
  if (!platform) return null;
  return platform === "windows" ? "windows" : platform === "darwin" ? "macos" : "linux";
}

export function systemLabel(system) {
  return SYSTEMS.find(([id]) => id === system)?.[1] || "Unknown system";
}

/** "Windows, macOS": the systems a query exists for. */
export function systemsText(sql) {
  return SYSTEMS.filter(([id]) => sql?.[id]).map(([, label]) => label).join(", ");
}

/** What can be asked: the whole fleet, one system, chosen devices — with how
 * many active devices each one means. */
export function targetOptions(nodes) {
  const active = activeNodes(nodes);
  const count = system => active.filter(n => systemOf(n.platform) === system).length;
  return [
    { id: "all", label: `The whole fleet (${active.length})`, count: active.length },
    ...SYSTEMS.map(([id, label]) => ({ id, label: `All ${label} devices (${count(id)})`, count: count(id) })),
    { id: "devices", label: "Chosen devices…", count: active.length },
  ];
}

export function activeNodes(nodes) {
  return (nodes || []).filter(n => n.status === "active");
}

/** Active devices whose installation is older than live queries: they answer
 * nothing until the client's installer is run on them again. */
export function outdatedNodes(nodes) {
  return activeNodes(nodes).filter(n => !n.live_since);
}

/** The validated queries by category, in the catalogue's order. */
export function catalogGroups(catalog) {
  const groups = new Map();
  for (const query of catalog || []) groups.set(query.category, [...(groups.get(query.category) || []), query]);
  return [...groups].map(([category, queries]) => ({ category, queries }));
}

// How long devices may still answer (the API accepts 5 minutes to 7 days).
export const LIFETIMES = [
  { minutes: 10, label: "10 minutes" },
  { minutes: 60, label: "1 hour" },
  { minutes: 24 * 60, label: "1 day" },
  { minutes: 7 * 24 * 60, label: "7 days" },
];

/** What is missing before the question can be asked, or "" when it is ready. */
export function missing({ mode, query, value, sql, target, nodeIds, options }) {
  if (mode === "sql" && !(sql || "").trim()) return "Write a query first";
  if (mode === "catalog") {
    if (!query) return "Choose a query";
    if (query.parameter && !(value || "").trim()) return `${query.parameter.label}: a value is needed`;
  }
  if (target === "devices") return nodeIds?.length ? "" : "Choose at least one device";
  return (options || []).find(o => o.id === target)?.count ? "" : "No active device matches this choice";
}

/** The body of the request to ask it. */
export function askBody({ mode, query, value, sql, title, target, nodeIds, minutes }) {
  const common = { target, minutes, ...(target === "devices" ? { node_ids: nodeIds } : {}) };
  return mode === "sql" ? { sql, title: (title || "").trim(), ...common }
    : { catalog_id: query.id, ...(query.parameter ? { value: value.trim() } : {}), ...common };
}

const STATES = {
  waiting:     { label: "waiting",       pill: "queued",    order: 3 },
  sent:        { label: "running",       pill: "running",   order: 2 },
  answered:    { label: "answered",      pill: "done",      order: 4 },
  failed:      { label: "failed",        pill: "failed",    order: 0 },
  no_answer:   { label: "no answer",     pill: "cancelled", order: 1 },
  cancelled:   { label: "cancelled",     pill: "cancelled", order: 5 },
  unsupported: { label: "not concerned", pill: "cancelled", order: 6 },
};

export function answerState(state) {
  return STATES[state] || { label: state || "unknown", pill: "queued", order: 9 };
}

/** The devices to look at first come first: failures, silence, running. */
export function sortedDevices(devices) {
  return [...(devices || [])].sort((a, b) =>
    answerState(a.state).order - answerState(b.state).order || a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
}

/** Why a device has not answered, in plain words. */
export function deviceNote(device) {
  if (device.state === "failed") return device.error || "osquery could not run the query";
  if (device.state === "unsupported") return `This query does not exist for ${device.system ? systemLabel(device.system) : "this device's system, still unknown"}`;
  if (["waiting", "no_answer"].includes(device.state) && !device.live_since) return "Installed before live queries: run the client's installer on it again";
  if (device.state === "waiting") return device.connectivity === "online" ? "Will fetch the query within a minute" : "Off or out of reach: it answers if it is back in time";
  if (device.state === "answered" && device.truncated) return "Too many rows: only the first ones were kept";
  return "";
}

/** {asked, answered, percent, text}: how far a query is, the devices it does
 * not concern left aside. */
export function progress(query) {
  const c = query?.counts || {};
  const asked = (query?.devices_total || 0) - (c.unsupported || 0);
  const answered = (c.answered || 0) + (c.failed || 0);
  const text = `${c.answered || 0} of ${asked} device${asked === 1 ? "" : "s"} answered`
    + (c.failed ? `, ${c.failed} failed` : "") + (c.no_answer ? `, ${c.no_answer} without answer` : "");
  return { asked, answered, percent: asked ? Math.round((answered / asked) * 100) : 0, text };
}

export function queryState(query) {
  if (query?.cancelled_at) return { label: "cancelled", pill: "cancelled" };
  return query?.open ? { label: "in progress", pill: "running" } : { label: "finished", pill: "done" };
}

const TARGETS = { all: "whole fleet", windows: "Windows devices", macos: "macOS devices", linux: "Linux devices", devices: "chosen devices" };

export function targetText(target) {
  return TARGETS[target] || target || "—";
}

/** Every column met in the rows, in the order they first appear. */
export function resultColumns(rows) {
  return [...new Set((rows || []).flatMap(row => Object.keys(row.values)))];
}

/** Rows whose device or values contain every word typed. */
export function filterRows(rows, text) {
  const words = (text || "").toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return rows || [];
  return (rows || []).filter(row => {
    const all = [row.device, ...Object.values(row.values)].join(" ").toLowerCase();
    return words.every(w => all.includes(w));
  });
}
