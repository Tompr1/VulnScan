// Activity log — pure helpers (no React, no fetch), tested under `node --test`
// (frontend/tests/).

export const CATEGORY_LABELS = {
  session: "Sessions", client: "Clients", scan: "Scans", view: "Records viewed", export: "Files exported",
  data: "Client data", access: "Accounts & rights", settings: "Settings", probe: "Probes", alert: "Alerts", other: "Other",
};

export const PERIODS = [
  ["24h", "Last 24 hours"], ["7d", "Last 7 days"], ["30d", "Last 30 days"], ["all", "All time"], ["custom", "Custom dates"],
];
const PERIOD_HOURS = { "24h": 24, "7d": 7 * 24, "30d": 30 * 24 };

export const NO_FILTERS = {
  period: "7d", from: "", to: "", user: "", client: "", category: "", event: "", outcome: "", ip: "", q: "",
};

/** What the API is asked for: only the filters set. A custom period is made
 * of the viewer's own days, its last day included. */
export function activityQuery(filters, now = new Date()) {
  const query = {};
  for (const name of ["user", "client", "category", "event", "outcome", "ip", "q"]) {
    const value = String(filters[name] ?? "").trim();
    if (value) query[name] = value;
  }
  if (filters.period === "custom") {
    const from = localDay(filters.from), to = localDay(filters.to);
    if (from) query.since = from.toISOString();
    if (to) { to.setDate(to.getDate() + 1); query.until = to.toISOString(); }
  } else if (PERIOD_HOURS[filters.period]) {
    query.since = new Date(now.getTime() - PERIOD_HOURS[filters.period] * 3600000).toISOString();
  }
  return query;
}

function localDay(text) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text || "");
  return m ? new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])) : null;
}

/** Are filters set, beyond the period shown by default? */
export function isFiltered(filters) {
  return Object.keys(NO_FILTERS).some(name => (filters[name] || "") !== NO_FILTERS[name]);
}

/** Another category: an action that is not of it is no longer asked for. */
export function withCategory(filters, category, actions) {
  const kept = !category || actions.some(a => a.event === filters.event && a.category === category);
  return { ...filters, category, event: kept ? filters.event : "" };
}

/** An alert is not something done: it shows as such, sent or not. */
export function itemStatus(item) {
  return item.category === "alert" ? { label: "alert", pill: "failed" } : outcomeStatus(item.outcome);
}

export function outcomeStatus(outcome) {
  return {
    success: { label: "done", pill: "done" }, denied: { label: "refused", pill: "failed" }, failed: { label: "failed", pill: "failed" },
  }[outcome] || { label: "—", pill: "queued" }; // rows from before outcomes were kept
}

const words = (name) => String(name).replaceAll("_", " ");
const capital = (text) => text.charAt(0).toUpperCase() + text.slice(1);

/** A value of the details, in words. */
export function valueText(value) {
  if (value === null || value === undefined || value === "") return "none";
  if (value === true) return "yes";
  if (value === false) return "no";
  if (Array.isArray(value)) return value.length ? value.map(valueText).join(", ") : "none";
  if (typeof value === "object") {
    return Object.entries(value).map(([name, v]) => `${words(name)}: ${valueText(v)}`).join(", ") || "none";
  }
  return String(value);
}

/** The details of a row as lines {label, text} or, for what changed,
 * {label, from, to}. What says nothing (an empty list) is left out. */
export function detailLines(details) {
  const lines = [];
  for (const [name, value] of Object.entries(details || {})) {
    if (name === "changes" && value && typeof value === "object") {
      const changes = Object.entries(value);
      for (const [field, change] of changes) {
        lines.push({ label: capital(words(field)), from: valueText(change?.from), to: valueText(change?.to) });
      }
      if (!changes.length) lines.push({ label: "Changes", text: "nothing changed" });
      continue;
    }
    if (value === null || value === "" || (typeof value === "object" && !Object.keys(value).length)) continue;
    const label = name === "replaced" ? "Secret replaced" : name === "removed" ? "Secret removed" : capital(words(name));
    lines.push({ label, text: valueText(value) });
  }
  return lines;
}

/** One line telling the main thing: what changed, or why it failed. */
export function summaryText(item) {
  const details = item.details || {};
  if (details.reason) return valueText(details.reason);
  const changes = Object.entries(details.changes || {});
  if (!changes.length) return "";
  const [field, change] = changes[0];
  const more = changes.length > 1 ? ` (+${changes.length - 1})` : "";
  const simple = [change?.from, change?.to].every(v => v === null || typeof v !== "object");
  return (simple ? `${words(field)}: ${valueText(change?.from)} → ${valueText(change?.to)}` : `${words(field)} changed`) + more;
}

// Where alerts are sent: [field, label, placeholder], secrets apart (they are
// never given back: an empty one keeps what is stored).
export const ALERT_CHANNELS = {
  email: {
    name: "E-mail (SMTP)",
    fields: [["smtp_host", "SMTP server", "smtp.example.com"], ["smtp_port", "Port", "587"], ["smtp_user", "User name", ""],
             ["from_email", "From", "v0cday@example.com"], ["to_email", "To", "security@example.com"]],
    secrets: [["smtp_pass", "Password"]],
  },
  slack: { name: "Slack", fields: [], secrets: [["webhook_url", "Webhook URL"]] },
  teams: { name: "Microsoft Teams", fields: [], secrets: [["webhook_url", "Webhook URL"]] },
  webhook: { name: "Webhook", fields: [], secrets: [["url", "URL"], ["secret", "Bearer secret (optional)"]] },
};

/** What saving a channel sends: the secrets only when typed. */
export function channelConfig(provider, values) {
  const { fields, secrets } = ALERT_CHANNELS[provider];
  const config = Object.fromEntries(fields.map(([name]) => [name, String(values[name] ?? "").trim()]));
  for (const [name] of secrets) if ((values[name] || "").trim()) config[name] = values[name].trim();
  return config;
}

/** "kept for 12 months", from a number of days (0: for ever). */
export function keptText(days) {
  if (!days) return "kept for ever";
  if (days === 365) return "kept for 12 months";
  return `kept for ${days} day${days === 1 ? "" : "s"}`;
}

/** "Chrome on macOS", from the browser's User-Agent. */
export function browserName(userAgent) {
  const ua = userAgent || "";
  if (!ua) return "unknown browser";
  const browser = [[/Edg\//, "Edge"], [/OPR\//, "Opera"], [/Firefox\//, "Firefox"], [/Chrome\//, "Chrome"], [/Safari\//, "Safari"]]
    .find(([pattern]) => pattern.test(ua))?.[1];
  const system = [[/iPhone|iPad/, "iOS"], [/Android/, "Android"], [/Windows/, "Windows"], [/Mac OS X|Macintosh/, "macOS"], [/Linux/, "Linux"]]
    .find(([pattern]) => pattern.test(ua))?.[1];
  if (!browser) return ua.slice(0, 40); // a script: "curl/8.4.0"
  return system ? `${browser} on ${system}` : browser;
}

const END_REASONS = {
  signed_out: "signed out", revoked: "ended by a super admin", password_changed: "password changed", account_deleted: "account deleted",
  purged: "platform purged",
};

export function sessionStatus(session) {
  if (session.active) return { label: session.current ? "this session" : "open", pill: "done" };
  return { label: session.ended_at ? END_REASONS[session.end_reason] || "ended" : "expired", pill: "queued" };
}

/** From sign-in to the last thing known of the session: "2 h 05". */
export function sessionLength(session) {
  const minutes = Math.round((new Date(session.ended_at || session.last_seen_at) - new Date(session.started_at)) / 60000);
  if (!Number.isFinite(minutes) || minutes < 1) return "under a minute";
  return minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${String(minutes % 60).padStart(2, "0")}`;
}

export function filterSessions(sessions, query) {
  const q = (query || "").trim().toLowerCase();
  if (!q) return sessions;
  return sessions.filter(s => [s.email, s.ip, s.location].some(text => (text || "").toLowerCase().includes(q)));
}

/** "20 Dec 2026, 15:54:07", in the viewer's time zone. */
export function momentText(iso) {
  const at = new Date(iso);
  if (!iso || Number.isNaN(at.getTime())) return "—";
  return at.toLocaleString("en-GB", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
