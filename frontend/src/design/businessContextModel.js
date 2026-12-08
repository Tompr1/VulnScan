// Business context — pure helpers (no React, no fetch), tested under
// `node --test` (frontend/tests/businessContextModel.test.mjs).
//
// A client's business context says how critical each thing it owns is,
// whether it is exposed to the internet and which environment it belongs to.
// It is said on folders (critical services), scan targets, devices, accounts
// and network zones; what is inside a folder or a zone inherits it.

export const CRITICALITY = [
  { value: 1, label: "Minimal", hint: "Nobody notices an outage" },
  { value: 2, label: "Low", hint: "Some inconvenience, easy workaround" },
  { value: 3, label: "Medium", hint: "A team is slowed down" },
  { value: 4, label: "High", hint: "A key activity stops" },
  { value: 5, label: "Vital", hint: "The business stops, legal or safety impact" },
];

export const EXPOSURE = [
  { value: "internet", label: "Internet-facing" },
  { value: "internal", label: "Internal network" },
  { value: "isolated", label: "Isolated network" },
];

export const ENVIRONMENT = [
  { value: "production", label: "Production" },
  { value: "staging", label: "Staging" },
  { value: "test", label: "Test" },
];

export const CMDB_TOOLS = [
  { value: "glpi", label: "GLPI" },
  { value: "servicenow", label: "ServiceNow" },
  { value: "itop", label: "iTop" },
  { value: "other", label: "Another tool / a spreadsheet" },
];

export const SECTORS = [
  { value: "health", label: "Health" },
  { value: "finance", label: "Banking, insurance" },
  { value: "public", label: "Public sector" },
  { value: "industry", label: "Industry" },
  { value: "energy", label: "Energy, utilities" },
  { value: "retail", label: "Retail" },
  { value: "services", label: "Services" },
  { value: "education", label: "Education, research" },
  { value: "other", label: "Other" },
];

export const REGULATIONS = [
  { value: "nis2_essential", label: "NIS2 — essential entity" },
  { value: "nis2_important", label: "NIS2 — important entity" },
  { value: "hds", label: "HDS (health data hosting)" },
  { value: "pci_dss", label: "PCI DSS (card payments)" },
  { value: "dora", label: "DORA (financial sector)" },
  { value: "gdpr_sensitive", label: "GDPR — sensitive personal data" },
  { value: "iso27001", label: "ISO 27001 certified" },
];

const KIND_LABELS = { asset: "folder", target: "target", device: "device", account: "account", zone: "network zone" };

export const CONTEXT_FIELDS = ["criticality", "exposure", "environment", "business_service", "owner"];

/** "Vital (5)", "Medium (3, default)" */
export function criticalityLabel(value, known = true) {
  const level = CRITICALITY.find(c => c.value === value);
  if (!level) return "—";
  return known ? `${level.label} (${value})` : `${level.label} (${value}, default)`;
}

export function labelOf(options, value) {
  return options.find(o => o.value === value)?.label || value || "—";
}

/** Where an inherited value was said: "from folder ERP", "from network zone DMZ (…)". */
export function originText(origin, self) {
  if (!origin) return "";
  if (self && origin.kind === self.kind && origin.id === self.id) return origin.source === "manual" ? "set here" : `set here by the ${origin.source}`;
  const what = `${KIND_LABELS[origin.kind] || origin.kind} ${origin.name || `#${origin.id}`}`;
  return origin.source === "manual" ? `from ${what}` : `from ${what} (${origin.source})`;
}

/** The short chips shown next to a name: ["Vital", "Internet"] — nothing for an unknown context. */
export function contextChips(context) {
  if (!context) return [];
  const chips = [];
  if (context.criticality_known !== false && context.criticality != null) {
    chips.push({ key: "criticality", text: CRITICALITY.find(c => c.value === context.criticality)?.label || "",
                 tone: context.criticality >= 4 ? "hot" : "plain" });
  }
  if (context.exposure === "internet") chips.push({ key: "exposure", text: "Internet", tone: "hot" });
  else if (context.exposure === "isolated") chips.push({ key: "exposure", text: "Isolated", tone: "plain" });
  if (context.environment && context.environment !== "production") {
    chips.push({ key: "environment", text: labelOf(ENVIRONMENT, context.environment), tone: "plain" });
  }
  return chips;
}

/** The form's values from a manual entry (empty strings for "inherit"). */
export function formFromEntry(entry) {
  const form = {};
  for (const field of CONTEXT_FIELDS) form[field] = entry?.[field] ?? "";
  return form;
}

/** The PUT body from the form: blank means "not said here". */
export function bodyFromForm(form) {
  const body = {};
  for (const field of CONTEXT_FIELDS) {
    const value = typeof form[field] === "string" ? form[field].trim() : form[field];
    if (value === "" || value == null) continue;
    body[field] = field === "criticality" ? Number(value) : value;
  }
  return body;
}

export function isEmptyBody(body) {
  return Object.keys(body).length === 0;
}

/** Asset deadlines form ({P1: "", …}) → {P1: 1} for PATCH /assets/<id>; null clears them. */
export function slaFromForm(form) {
  const out = {};
  for (const p of ["P1", "P2", "P3", "P4"]) {
    const n = Number(String(form[p] ?? "").trim());
    if (String(form[p] ?? "").trim() !== "" && Number.isInteger(n) && n >= 1 && n <= 3650) out[p] = n;
  }
  return Object.keys(out).length ? out : null;
}

export function slaFormFrom(overrides) {
  const form = {};
  for (const p of ["P1", "P2", "P3", "P4"]) form[p] = overrides?.[p] != null ? String(overrides[p]) : "";
  return form;
}

/** A CIDR as people type it: "10.1.0.0/16", or a bare IPv4 (taken as /32). */
export function looksLikeCidr(text) {
  const value = (text || "").trim();
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/(\d{1,2}))?$/.exec(value);
  if (v4) {
    return v4.slice(1, 5).every(n => Number(n) <= 255) && (v4[6] === undefined || Number(v4[6]) <= 32);
  }
  return /^[0-9a-f:]+(\/\d{1,3})?$/i.test(value) && value.includes(":");
}

// ── Set-up wizard ──────────────────────────────────────────────────────────

export const WIZARD_STEPS = [
  { id: "cmdb", title: "CMDB" },
  { id: "client", title: "The client" },
  { id: "services", title: "Critical services" },
  { id: "zones", title: "Network zones" },
  { id: "summary", title: "Summary" },
];

/** May the wizard leave this step? (the CMDB question needs an answer). */
export function canLeaveStep(step, profile) {
  if (step === "cmdb") return profile.has_cmdb === false || (profile.has_cmdb === true && !!profile.cmdb_tool);
  return true;
}

/** What the summary tells the MSP to do next, from the profile. */
export function nextSteps(profile, counts) {
  const steps = [];
  if (profile.has_cmdb) {
    const tool = labelOf(CMDB_TOOLS, profile.cmdb_tool);
    steps.push(`Import its ${tool} export (CSV or Excel) under “CMDB” on this page; what you describe here wins over it. A direct connection to ${tool} comes later.`);
  } else {
    steps.push("Without a CMDB, v0cday suggests criticalities from what scans, the device inventory and the directory reveal (domain controllers, databases, administrators…); you validate the vital ones under “Suggestions”.");
  }
  if (!counts.services) steps.push("No critical service yet: add the client's vital applications as folders, then put their targets in them.");
  if (!counts.zones) steps.push("No network zone yet: describing the DMZ and the server ranges gives every scan target there its context.");
  steps.push("Fine-tune any folder, target, device or account from its page (\"Business context\" button).");
  return steps;
}

// ── Suggestions (inferred from scans, devices, accounts) ───────────────────

/** Suggestions by what is left to do: to review, applied, turned down, and
 * those a person's own criticality overrides anyway. */
export function groupSuggestions(items) {
  const groups = { pending: [], applied: [], rejected: [], overridden: [] };
  for (const item of items || []) {
    if (item.status === "rejected") groups.rejected.push(item);
    else if (item.overridden && item.status === "suggested") groups.overridden.push(item);
    else if (item.status === "suggested") groups.pending.push(item);
    else groups.applied.push(item);
  }
  return groups;
}

/** "Vital (5) · Internet-facing · Test" */
export function proposalText(values) {
  const parts = [];
  if (values?.criticality != null) parts.push(criticalityLabel(values.criticality));
  if (values?.exposure) parts.push(labelOf(EXPOSURE, values.exposure));
  if (values?.environment) parts.push(labelOf(ENVIRONMENT, values.environment));
  return parts.join(" · ") || "—";
}

/** What a refresh did, in one sentence. */
export function refreshText(result) {
  const parts = [];
  if (result.suggested) parts.push(`${result.suggested} new to review`);
  if (result.applied) parts.push(`${result.applied} applied`);
  if (result.removed) parts.push(`${result.removed} withdrawn`);
  if (!parts.length) return "Nothing new: the suggestions are up to date.";
  const findings = result.findings_updated
    ? ` ${result.findings_updated} open finding${result.findings_updated > 1 ? "s" : ""} changed priority.`
    : "";
  return `Suggestions: ${parts.join(", ")}.${findings}`;
}

/** The subjects to send to /suggestions/decide. */
export function subjectsOf(items) {
  return (items || []).map(i => ({ kind: i.kind, id: i.id }));
}

// ── CMDB import ────────────────────────────────────────────────────────────

export const CMDB_FIELDS = [
  { value: "name", label: "Name / host name", identifies: true },
  { value: "address", label: "IP address", identifies: true },
  { value: "serial", label: "Serial number", identifies: true },
  { value: "criticality", label: "Criticality" },
  { value: "environment", label: "Environment" },
  { value: "exposure", label: "Exposure" },
  { value: "business_service", label: "Business service" },
  { value: "owner", label: "Owner" },
];

/** A column to recognize each item by: name, IP address or serial number. */
export function canImport(mapping) {
  return CMDB_FIELDS.some(f => f.identifies && mapping?.[f.value] != null);
}

/** The select's value ("" for none) → the mapping's column index. */
export function withColumn(mapping, field, value) {
  return { ...mapping, [field]: value === "" || value == null ? null : Number(value) };
}

/** What an import did, in one sentence. */
export function importText(result) {
  const parts = [`${result.items} item${result.items === 1 ? "" : "s"} imported`];
  parts.push(`${result.matched_items} recognized among what v0cday scans or manages`);
  if (result.import?.skipped_count) parts.push(`${result.import.skipped_count} row${result.import.skipped_count > 1 ? "s" : ""} skipped`);
  const findings = result.findings_updated
    ? ` ${result.findings_updated} open finding${result.findings_updated > 1 ? "s" : ""} changed priority.`
    : "";
  return `${parts.join(", ")}.${findings}`;
}

// ── GLPI connection ────────────────────────────────────────────────────────

export const GLPI_ITEMTYPES = [
  { value: "Computer", label: "Computers" },
  { value: "NetworkEquipment", label: "Network devices" },
  { value: "Printer", label: "Printers" },
  { value: "Phone", label: "Phones" },
];
export const SYNC_FREQUENCIES = [
  { value: "daily", label: "Every day" },
  { value: "weekly", label: "Every week" },
  { value: "manual", label: "Only on demand" },
];

/** The settings form from the stored connection (tokens stay empty: the
 * stored ones are kept unless retyped). */
export function glpiForm(connection) {
  return {
    url: connection?.url?.replace(/\/apirest\.php$/, "") || "",
    user_token: "",
    app_token: "",
    entity_id: connection?.entity_id ?? "",
    itemtypes: connection?.itemtypes || ["Computer", "NetworkEquipment"],
    sync_frequency: connection?.sync_frequency || "daily",
  };
}

/** What the API takes: a token left empty is not sent (the stored one is
 * kept), except removing the App-Token on purpose. */
export function glpiBody(form, { mapping, scale, removeAppToken = false } = {}) {
  const body = {
    url: form.url.trim(),
    itemtypes: form.itemtypes,
    entity_id: form.entity_id === "" || form.entity_id == null ? null : Number(form.entity_id),
    sync_frequency: form.sync_frequency,
  };
  if (form.user_token.trim()) body.user_token = form.user_token.trim();
  if (form.app_token.trim()) body.app_token = form.app_token.trim();
  else if (removeAppToken) body.app_token = "";
  if (mapping) body.mapping = mapping;
  if (scale) body.scale = scale;
  return body;
}

/** The last sync of the connection, in one line. */
export function glpiStatusText(connection, now = new Date()) {
  if (!connection) return "";
  const when = (iso) => {
    const minutes = Math.round((now - new Date(iso)) / 60000);
    if (minutes < 1) return "just now";
    if (minutes < 60) return `${minutes} min ago`;
    if (minutes < 48 * 60) return `${Math.round(minutes / 60)} h ago`;
    return `${Math.round(minutes / 1440)} days ago`;
  };
  if (connection.last_sync_status === "queued") return "Sync in progress…";
  if (!connection.last_sync_at) return "Never synced yet.";
  const prefix = connection.last_sync_status === "error" ? "Last sync failed" : "Synced";
  return `${prefix} ${when(connection.last_sync_at)}${connection.last_sync_message ? `: ${connection.last_sync_message}` : "."}`;
}

// ── What to handle first ───────────────────────────────────────────────────

export const PRIORITY_KEYS = ["P1", "P2", "P3", "P4", "none"];
export const REPORT_FORMATS = [
  { value: "pdf", label: "PDF" }, { value: "xlsx", label: "Excel" },
  { value: "csv", label: "CSV" }, { value: "md", label: "Markdown" },
];

/** The deadline of a finding, as people say it. */
export function deadlineText(item) {
  const left = item?.days_left;
  if (left == null) return "No deadline";
  if (left < -1) return `${-left} days late`;
  if (left === -1) return "1 day late";
  if (left === 0) return "Due today";
  if (left === 1) return "Due tomorrow";
  return `In ${left} days`;
}

/** The filters in force, one chip each (the list is of all findings when none). */
export function filterChips(filters) {
  const chips = [];
  if (filters.withoutService) chips.push({ key: "service", label: "Without a business service" });
  else if (filters.service != null) chips.push({ key: "service", label: `Service: ${filters.service}` });
  if (filters.priority) chips.push({ key: "priority", label: filters.priority === "none" ? "No priority" : filters.priority });
  if (filters.overdue) chips.push({ key: "overdue", label: "Past their deadline" });
  return chips;
}

/** Remove one chip's filter. */
export function withoutFilter(filters, key) {
  if (key === "service") { const { service, withoutService, ...rest } = filters; return rest; }
  const { [key]: _, ...rest } = filters;
  return rest;
}

/** A line for the dashboard: what is open first and what is late. */
export function workloadHeadline(counts) {
  if (!counts) return "";
  const urgent = (counts.P1?.open || 0) + (counts.P2?.open || 0);
  const late = PRIORITY_KEYS.reduce((n, k) => n + (counts[k]?.overdue || 0), 0);
  if (!urgent && !late) return "Nothing urgent: no P1 or P2 finding open, no deadline passed.";
  const parts = [];
  if (urgent) parts.push(`${urgent} P1–P2 finding${urgent > 1 ? "s" : ""} open`);
  if (late) parts.push(`${late} past ${late > 1 ? "their" : "its"} deadline`);
  return `${parts.join(", ")}.`;
}

/** Query of the workload view: only the filters that are set. */
export function workloadQuery({ service, withoutService, priority, overdue, limit } = {}) {
  const params = new URLSearchParams();
  if (withoutService) params.set("without_service", "true");
  else if (service != null) params.set("service", service);
  if (priority) params.set("priority", priority);
  if (overdue) params.set("overdue", "true");
  if (limit) params.set("limit", String(limit));
  return params.toString();
}

// ── Servers and URLs of a service ────────────────────────────────────────────
// A light mirror of app/business_context/service_targets.py: the server
// has the last word (422 with the lines it refuses).

const LABEL = "[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?";
const HOST_NAME = new RegExp(`^${LABEL}(?:\\.${LABEL})*\\.?$`, "i");

function isIPv4(text) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(text) && text.split(".").every(n => Number(n) <= 255);
}

function isIPv6(text) {
  return /^[0-9a-f:.]+$/i.test(text) && text.includes(":") && text.split(":").length >= 3 && text.split(":").length <= 9;
}

function isHostName(text) {
  return HOST_NAME.test(text) && !text.replace(/\.$/, "").split(".").every(l => /^\d+$/.test(l));
}

function isHost(text) {
  return isIPv4(text) || isIPv6(text) || isHostName(text);
}

/** A typed line: "target", "range", "invalid", or null when blank. */
export function targetKind(line) {
  const text = (line || "").trim();
  if (!text) return null;
  if (text.length > 255 || /\s/.test(text)) return "invalid";
  if (text.includes("://")) {
    let url;
    try { url = new URL(text); } catch { return "invalid"; }
    const host = url.hostname.replace(/^\[|\]$/g, "");
    return ["http:", "https:"].includes(url.protocol) && host && isHost(host) ? "target" : "invalid";
  }
  if (text.includes("/")) {
    if (!looksLikeCidr(text)) return "invalid";
    const bits = Number(text.split("/")[1]);
    return bits === (text.includes(":") ? 128 : 32) ? "target" : "range";
  }
  const bracketed = /^\[([^\]]+)\](:\d{1,5})?$/.exec(text);
  if (bracketed) return isIPv6(bracketed[1]) ? "target" : "invalid";
  const withPort = /^([^:]+):\d{1,5}$/.exec(text);
  return isHost(withPort ? withPort[1] : text) ? "target" : "invalid";
}

/** The lines of a "Servers and URLs" field: targets (no duplicates), and
 *  the lines refused. */
export function parseTargetLines(text) {
  const targets = [], invalid = [], ranges = [];
  const seen = new Set();
  for (const raw of (text || "").split("\n")) {
    const line = raw.trim();
    const kind = targetKind(line);
    if (kind === "range") ranges.push(line);
    else if (kind === "invalid") invalid.push(line);
    else if (kind === "target" && !seen.has(line.toLowerCase())) {
      seen.add(line.toLowerCase());
      targets.push(line);
    }
  }
  return { targets, invalid, ranges, ok: !invalid.length && !ranges.length };
}

/** A service name that is in fact a server: an address, a URL, or a full
 *  host name ("erp.corp.local"). "ERP" or "SRV-ERP" stay service names. */
export function looksLikeServer(name) {
  const text = (name || "").trim();
  if (targetKind(text) !== "target" || text.includes("/") && !text.includes("://")) return false;
  if (text.includes("://")) return true;
  const host = (/^\[([^\]]+)\]/.exec(text)?.[1]) ?? (/^([^:]+):\d{1,5}$/.exec(text)?.[1]) ?? text;
  if (isIPv4(host) || isIPv6(host)) return true;
  const labels = host.replace(/\.$/, "").split(".");
  return labels.length >= 2 && /^[a-z]{2,}$/i.test(labels[labels.length - 1]);
}

/** The "Targets" cell of a service. */
export function targetsText(count) {
  if (!count) return "Empty: nothing inherits its criticality yet";
  return `${count} target${count === 1 ? "" : "s"}`;
}

/** What happened to the servers sent (POST …/targets or a new service). */
export function placedText(placed) {
  if (!placed) return "";
  const parts = [];
  const added = placed.added?.length || 0;
  if (added) parts.push(`${added} server${added === 1 ? "" : "s"} added`);
  if (placed.already_here?.length) parts.push(`already in it: ${placed.already_here.join(", ")}`);
  if (placed.elsewhere?.length) {
    parts.push(`left in their own folder (a target has one folder): ${
      placed.elsewhere.map(e => `${e.target} in ${e.folder}`).join(", ")}`);
  }
  if (!parts.length) return "";
  const text = parts.join("; ");
  return text[0].toUpperCase() + text.slice(1) + ".";
}
