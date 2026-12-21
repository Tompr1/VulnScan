// Routes — pure helpers (no React, no fetch), tested under `node --test`
// (frontend/tests/).
//
// Like the ADOMs of FortiManager, the app works in one context at a time:
// - a client: "#/c/<client id>/<page>", a device page under
//   "#/c/<client id>/inventory/devices/<device id>", the live queries ready to
//   ask one osquery device under "…/live-queries/devices/<agent id>", a directory account page
//   under "#/c/<client id>/identities/<account id>", a folder of assets under
//   "#/c/<client id>/assets/<folder id>" and one of its machines (a scan
//   target) under "…/assets/<folder id>/t/<target, URI-encoded>". Alert links use the same
//   form (backend: app/inventory/alerts.py DeviceLinks), so a link opens the
//   right client whichever one was open last;
// - Root, the platform itself, for global admins: "#/root/<page>" — what
//   every client shares (reference datasets, Threat Intel), the clients and
//   the accounts (super admins included), the platform's version.
// Hash routes need no server rewrite.

export const CLIENT_PAGES = [
  "dashboard", "assets", "inventory", "identities", "jobs", "profiles", "reports",
  "credentials", "threat-intel", "attack-graph", "analytics", "settings", "business-context", "workload", "live-queries",
];
export const ROOT_PAGES = ["overview", "access", "activity", "probes", "datasets", "threat-intel", "leak-sources", "platform"];
export const DEFAULT_PAGE = "dashboard";
export const ROOT_DEFAULT_PAGE = "overview";

// Pages that lived in each client before Root existed: old links open them in Root.
const MOVED_TO_ROOT = new Set(["datasets", "access"]);
// Pages of a client only its admins open: an analyst or a viewer lands on
// the dashboard instead.
const ADMIN_PAGES = new Set(["settings"]);

/** May this session open this page of its client? */
export function canOpenPage(user, page) {
  return !ADMIN_PAGES.has(page) || user?.role === "admin" || !!user?.is_global_admin;
}

/** "#/root/<page>", or "#/c/<client>/<page>[/devices/<id>]", "…/identities/<id>",
 * "…/assets/<folder>[/t/<target>]" */
export function routeHash({ root = false, clientId = null, page, deviceId = null, accountId = null, assetId = null, target = null }) {
  if (root) return `#/root/${ROOT_PAGES.includes(page) ? page : ROOT_DEFAULT_PAGE}`;
  const base = `#/c/${clientId}/${page || DEFAULT_PAGE}`;
  if ((page === "inventory" || page === "live-queries") && deviceId != null) return `${base}/devices/${deviceId}`;
  if (page === "identities" && accountId != null) return `${base}/${accountId}`;
  if (page === "assets" && assetId != null) {
    return target ? `${base}/${assetId}/t/${encodeURIComponent(target)}` : `${base}/${assetId}`;
  }
  return base;
}

/**
 * The route a hash names: {root, clientId, page, deviceId, accountId, assetId, target}.
 * - Root: {root: true, clientId: null}; an unknown Root page is its overview;
 * - clientId is null for a link from before clients were in the URL
 *   ("#/inventory/devices/7"): it opens in the current client;
 * - an unknown page of a client falls back to its dashboard;
 * - Datasets and Access of a client (old links) are Root's;
 * - "inventory/identities[/<id>]" (the first account links) is the
 *   Identities page;
 * - "assets/<folder>/t/<target>": a target that cannot be decoded opens
 *   its folder;
 * - null when the hash names no route at all.
 */
export function parseRoute(hash) {
  const path = (hash || "").replace(/^#/, "").replace(/\/+$/, "");
  const parts = path.split("/").slice(1); // "" before the leading "/"
  if (parts[0] === "root") return rootRoute(parts[1]);
  if (parts[0] === "c") {
    if (!/^\d+$/.test(parts[1] || "")) return null;
    return clientRoute(Number(parts[1]), parts.slice(2), true);
  }
  if (parts.length && (CLIENT_PAGES.includes(parts[0]) || MOVED_TO_ROOT.has(parts[0]))) return clientRoute(null, parts, false);
  return null;
}

function rootRoute(page) {
  return { root: true, clientId: null, page: ROOT_PAGES.includes(page) ? page : ROOT_DEFAULT_PAGE, ...NO_SUBJECT };
}

function clientRoute(clientId, parts, lenient) {
  if (MOVED_TO_ROOT.has(parts[0])) return rootRoute(parts[0]);
  if (parts[0] === "inventory" && parts[1] === "identities") return clientRoute(clientId, parts.slice(1), lenient);
  const page = CLIENT_PAGES.includes(parts[0]) ? parts[0] : null;
  if (!page) return lenient ? { root: false, clientId, page: DEFAULT_PAGE, ...NO_SUBJECT } : null;
  const id = (text) => (/^\d+$/.test(text || "") ? Number(text) : null);
  const device = (page === "inventory" || page === "live-queries") && parts[1] === "devices" ? id(parts[2]) : null;
  const account = page === "identities" ? id(parts[1]) : null;
  const asset = page === "assets" ? id(parts[1]) : null;
  const target = asset != null && parts[2] === "t" ? decoded(parts.slice(3).join("/")) : null;
  return { root: false, clientId, page, deviceId: device, accountId: account, assetId: asset, target };
}

// What a page shows inside it, when nothing is open.
const NO_SUBJECT = { deviceId: null, accountId: null, assetId: null, target: null };

function decoded(text) {
  try { return decodeURIComponent(text) || null; } catch { return null; }
}

/** The session is on Root: a global admin with no client open. */
export function isRootSession(user) {
  return !!user?.is_global_admin && (user?.workspace_id ?? null) == null;
}

/**
 * What the app does with the URL once signed in:
 * - {action: "pick"}: nothing open yet — show the selection window;
 * - {action: "redirect", hash}: rewrite the URL in place (no route, an old
 *   link, Root asked by an account that may not open it);
 * - {action: "switch", clientId}: the link names another client — open it;
 * - {action: "switch-root"}: the link names Root, a client is open — open Root;
 * - {action: "show", route}: render the page.
 */
export function resolveRoute(route, user) {
  const current = user?.workspace_id ?? null;
  const globalAdmin = !!user?.is_global_admin;
  if (route?.root) {
    if (!globalAdmin) return current == null ? { action: "pick" } : { action: "redirect", hash: routeHash({ clientId: current }) };
    return current == null ? { action: "show", route } : { action: "switch-root" };
  }
  if (route?.clientId != null && route.clientId !== current) return { action: "switch", clientId: route.clientId };
  if (current == null) {
    // On Root, a link without a client cannot say which client it means.
    return isRootSession(user) && !route ? { action: "redirect", hash: routeHash({ root: true }) } : { action: "pick" };
  }
  if (!route || route.clientId == null) {
    return { action: "redirect", hash: routeHash({ ...route, root: false, clientId: current }) };
  }
  if (!canOpenPage(user, route.page)) return { action: "redirect", hash: routeHash({ clientId: current }) };
  return { action: "show", route };
}

// ── Client display ───────────────────────────────────────────────────────

/** Up to two initials of a client's name ("Acme Corp" → "AC"). */
export function clientInitials(name) {
  const words = (name || "").trim().split(/[\s._-]+/).filter(Boolean);
  const letters = words.length > 1 ? words[0][0] + words[1][0] : (words[0] || "?").slice(0, 2);
  return letters.toUpperCase();
}

/** A stable hue per client, to tell clients apart at a glance. */
export function clientHue(id) {
  return (Number(id) * 137) % 360;
}

/** Clients matching a search, by name. */
export function filterClients(clients, query) {
  const q = (query || "").trim().toLowerCase();
  return q ? clients.filter(c => (c.name || "").toLowerCase().includes(q)) : clients;
}
