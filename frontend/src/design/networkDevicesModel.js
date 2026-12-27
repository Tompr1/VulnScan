// Network devices — pure helpers (no React, no fetch), tested under `node --test`.

const OUTCOMES = {
  connected: { tone: "ok", title: "Connected", help: "The probe signed in and read the version. It only sends commands that display." },
  host_key_unknown: {
    tone: "warn", title: "Approve this device's SSH key", approve: "Approve and sign in",
    help: "Nothing was sent to the device yet. Compare this fingerprint with the one shown on the device itself, then approve it.",
  },
  host_key_changed: {
    tone: "err", title: "The SSH key of this device changed", approve: "Replace the approved key",
    help: "The probe stopped before sending the password. Expected after a replacement or a factory reset; otherwise another machine may be answering in its place.",
  },
  unreachable: { tone: "err", title: "Device unreachable", help: "Check the address, the port, and that the device accepts SSH from the probe." },
  not_ssh: { tone: "err", title: "No usable SSH on this port", help: "Check the SSH port, and that SSH is enabled on this interface." },
  auth_failed: { tone: "err", title: "Sign-in refused", help: "Check the credential, and that the account may sign in from the probe's address. Only one attempt was made, to avoid locking the account." },
  session_refused: { tone: "err", title: "Signed in, but no session allowed", help: "The account needs the right to open a command-line session." },
  credential_unusable: { tone: "err", title: "Credential unusable", help: "Choose another credential, or save this one again in Credentials." },
  out_of_scope: { tone: "err", title: "Refused by the probe", help: "The device is outside the networks this probe may reach." },
  no_answer: { tone: "err", title: "No answer from the probe", help: "" },
  error: { tone: "err", title: "Test failed", help: "" },
};

export const isTesting = (device) => ["queued", "running"].includes(device?.check?.status);

/** What the card says of the last connection test. */
export function checkSummary(device) {
  const check = device?.check;
  if (isTesting(device)) {
    if (check.status === "queued" && check.unattended) {
      return { tone: "wait", title: "Waiting for its turn…", help: "The probe reads the devices one after the other. “Read device” puts this one first." };
    }
    return { tone: "wait", title: check.status === "queued" ? "Waiting for the probe…" : "The probe is testing the connection…", help: "" };
  }
  if (!check) return { tone: "idle", title: "Not tested yet", help: "Test the connection to check the address, the port and the credential." };
  // Signed in, but the version was not read: the detail says why.
  if (check.outcome === "connected" && check.detail) return { tone: "warn", title: "Connected, version not read", help: "" };
  return OUTCOMES[check.outcome] || { tone: "err", title: check.outcome || "Test failed", help: "" };
}

/** The key to approve, or null when there is nothing to approve. */
export function keyToApprove(device) {
  if (isTesting(device) || !["host_key_unknown", "host_key_changed"].includes(device?.check?.outcome)) return null;
  const seen = device.check.host_key;
  // Approved since, the next test not run yet.
  return seen && seen.fingerprint !== device.host_key?.fingerprint ? seen : null;
}

/** "12 days 1 hour", the two largest units. */
export function uptimeText(seconds) {
  if (seconds == null) return null;
  const units = [["day", 86400], ["hour", 3600], ["minute", 60]];
  const parts = [];
  for (const [name, size] of units) {
    const n = Math.floor(seconds / size);
    seconds %= size;
    if (n) parts.push(`${n} ${name}${n > 1 ? "s" : ""}`);
  }
  return parts.slice(0, 2).join(" ") || "Less than a minute";
}

/** What the device said it is, as [label, value] pairs; unread ones are said so. */
export function identityLines(identity) {
  if (!identity) return [];
  return [
    ["Operating system", identity.platform_label],
    ["Version", withBuild(identity)],
    ["Model", identity.model],
    ["Serial number", identity.serial_number],
    ["Host name", identity.hostname],
    ["Uptime at that time", uptimeText(identity.uptime_seconds)],
  ].map(([label, value]) => [label, value || null]);
}

export const withBuild = (v) => v.version + (v.build ? ` (build ${v.build})` : "");

/** The versions run before the current one, the most recent first. */
export function pastVersions(device) {
  const versions = device?.versions || [];
  // Forgotten identity (another key, another port): every known version is past.
  const past = device?.identity ? versions.slice(1) : versions;
  return past.map(v => ({ label: `${v.platform_label} ${withBuild(v)}`, from: v.first_read_at, to: v.last_read_at, serial: v.serial_number }));
}

/** The settings form → the API body; throws a message for the person. */
export function deviceBody(target, form, admin = false) {
  const text = String(form.ssh_port ?? "").trim();
  const port = Number(text);
  if (!/^\d+$/.test(text) || port < 1 || port > 65535) throw new Error("SSH port: a number from 1 to 65535");
  return {
    target, vendor: form.vendor, kind: form.kind, ssh_port: port,
    credential_id: form.credential_id ? Number(form.credential_id) : null,
    // Only an administrator chooses; left out, it stays as it is.
    ...(admin ? { read_configuration: !!form.read_configuration } : {}),
    ...(form.read_every_days === undefined ? {} : { read_every_days: Number(form.read_every_days) }),
  };
}

/** Credentials that can open an SSH session. */
export const sshCredentials = (credentials) => (credentials || []).filter(c => (c.kind || "ssh") === "ssh");

/** The configurations kept, each with the id of the one before it (null for the oldest). */
export const withPrevious = (configurations) =>
  (configurations || []).map((c, i, all) => ({ ...c, previous: all[i + 1]?.id ?? null }));

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

/** "412 lines, 9 secrets hidden" */
export const configurationSize = (c) => plural(c.lines, "line") + (c.masked ? `, ${plural(c.masked, "secret")} hidden` : ", no secret found");

/** "3 lines added, 1 line removed" */
export const changesSummary = (changes) =>
  (changes.added || changes.removed ? `${plural(changes.added, "line")} added, ${plural(changes.removed, "line")} removed` : "No difference");

/** The color of a score's letter. */
export const gradeTone = (grade) => ({ A: "ok", B: "ok", C: "warn", D: "warn" }[grade] || "err");

/** "3 gaps", for the card. */
export const gapsText = (score) => (score.gaps ? plural(score.gaps, "gap") : "No gap found");

/** The checks of an assessment, by answer; each keeps its order (by severity). */
export function checksByStatus(assessment) {
  const having = (status) => (assessment?.checks || []).filter(c => c.status === status);
  return { failed: having("failed"), unknown: having("unknown"), passed: having("passed") };
}

// ── Every device of the client ───────────────────────────────────────────

/** How often a device can be read on its own. */
export const READ_EVERY = [
  { days: 0, label: "Only when asked" }, { days: 1, label: "Every day" }, { days: 7, label: "Every week" }, { days: 30, label: "Every 30 days" },
];

/** What a row says under the last reading: nothing when all is well. */
export function deviceState(d) {
  if (isTesting(d)) return { tone: "wait", text: d.check.status === "queued" ? "Waiting for the probe…" : "Being read…" };
  if (!d.has_credential) return { tone: "warn", text: "Choose a credential" };
  if (d.check?.outcome === "host_key_changed") return { tone: "err", text: "Its SSH key changed" };
  if (!d.key_approved) return { tone: "warn", text: d.check ? "Approve its SSH key" : "Test the connection" };
  if (d.check && d.check.outcome !== "connected") return { tone: "err", text: `Last attempt: ${checkSummary(d).title.toLowerCase().replace("ssh", "SSH")}` };
  if (d.check?.detail) return { tone: "warn", text: "Connected, version not read" };
  if (d.check?.configuration_problem) return { tone: "warn", text: "Configuration not read" };
  return { tone: "ok", text: "" };
}

const weak = (d) => "DEF".includes(d.configuration_score?.grade || "-");
const notReadable = (d) => ["warn", "err"].includes(deviceState(d).tone);
const needsAttention = (d) => d.exploited || d.support === "ended" || weak(d) || (d.findings?.critical || 0) > 0 || notReadable(d);

export const FLEET_FILTERS = [
  { id: "all", label: "All devices", keep: () => true },
  { id: "attention", label: "Need attention", keep: needsAttention },
  { id: "exploited", label: "Exploited vulnerability", keep: (d) => d.exploited },
  { id: "unsupported", label: "Out of support", keep: (d) => d.support === "ended" },
  { id: "weak", label: "Configuration D or below", keep: weak },
  { id: "unreadable", label: "Reading to fix", keep: notReadable },
];

/** The devices to show, the most urgent first. */
export function filterFleet(devices, { q = "", filter = "all" } = {}) {
  const words = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const { keep } = FLEET_FILTERS.find(f => f.id === filter) || FLEET_FILTERS[0];
  const text = (d) => [d.name, d.target, d.folder, d.vendor_label, d.kind_label, d.identity?.platform_label, d.identity?.version,
    d.identity?.model, d.identity?.serial_number].filter(Boolean).join(" ").toLowerCase();
  const urgency = (d) => [d.exploited ? 1 : 0, d.findings?.critical || 0, d.support === "ended" ? 1 : 0, d.findings?.high || 0,
    notReadable(d) ? 1 : 0, d.findings?.medium || 0];
  return (devices || []).filter(d => keep(d) && words.every(w => text(d).includes(w))).map(d => [urgency(d), d])
    .sort(([a, x], [b, y]) => { const i = a.findIndex((n, k) => n !== b[k]); return i < 0 ? x.name.localeCompare(y.name) : b[i] - a[i]; })
    .map(([, d]) => d);
}

export function fleetFigures(devices) {
  const count = (keep) => (devices || []).filter(keep).length;
  return {
    total: count(() => true), read: count(d => d.identity), exploited: count(d => d.exploited),
    unsupported: count(d => d.support === "ended"), scored: count(d => d.configuration_score), weak: count(weak),
  };
}

/** When the schedule reads the device next. */
export function nextReadText(d, now = new Date()) {
  if (!d.read_every_days) return "Only when asked";
  if (!d.has_credential || !d.key_approved) return "Once it can sign in";
  const next = new Date(d.next_read_at);
  return next <= now ? "Now" : next.toLocaleDateString();
}

/** What to say after asking for several readings. */
export const readingsStarted = ({ started, skipped }) => ({
  text: started ? `${plural(started, "device")} waiting for the probe, which reads them one after the other.` : "No reading started.", skipped,
});
