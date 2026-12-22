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

const withBuild = (v) => v.version + (v.build ? ` (build ${v.build})` : "");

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
