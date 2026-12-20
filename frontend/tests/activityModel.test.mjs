import { test } from "node:test";
import assert from "node:assert/strict";

import {
  CATEGORY_LABELS, NO_FILTERS, activityQuery, browserName, channelConfig, detailLines, filterSessions, isFiltered, itemStatus, keptText,
  momentText, outcomeStatus,
  sessionLength, sessionStatus, summaryText, valueText, withCategory,
} from "../src/design/activityModel.js";
import { parseRoute, routeHash } from "../src/design/routes.js";

const MIDI = new Date("2026-12-20T12:00:00Z");

test("la page Activity a son adresse dans Root", () => {
  assert.equal(routeHash({ root: true, page: "activity" }), "#/root/activity");
  assert.equal(parseRoute("#/root/activity").page, "activity");
});

test("la requête ne porte que les filtres remplis", () => {
  assert.deepEqual(activityQuery({ ...NO_FILTERS, period: "all" }, MIDI), {});
  assert.deepEqual(activityQuery({ ...NO_FILTERS, period: "24h", user: "a@b.c", ip: "  ", q: " erp " }, MIDI),
                   { user: "a@b.c", q: "erp", since: "2026-12-19T12:00:00.000Z" });
});

test("une période choisie comprend son dernier jour, dans le fuseau de la personne", () => {
  const { since, until } = activityQuery({ ...NO_FILTERS, period: "custom", from: "2026-12-30", to: "2026-12-31" }, MIDI);
  assert.equal(new Date(since).getTime(), new Date(2026, 11, 30).getTime());
  assert.equal(new Date(until).getTime(), new Date(2027, 0, 1).getTime());
  assert.deepEqual(activityQuery({ ...NO_FILTERS, period: "custom", from: "x", to: "" }, MIDI), {});
});

test("« Clear » n'apparaît que si un filtre est posé", () => {
  assert.equal(isFiltered(NO_FILTERS), false);
  assert.equal(isFiltered({ ...NO_FILTERS, outcome: "denied" }), true);
  assert.equal(isFiltered({ ...NO_FILTERS, period: "all" }), true);
});

test("changer de catégorie oublie une action qui n'en fait pas partie", () => {
  const actions = [{ event: "scan.launched", category: "scan" }];
  const filtres = { ...NO_FILTERS, event: "scan.launched" };
  assert.equal(withCategory(filtres, "scan", actions).event, "scan.launched");
  assert.equal(withCategory(filtres, "export", actions).event, "");
  assert.equal(withCategory(filtres, "", actions).event, "scan.launched");
});

test("les détails se lisent en mots, avant et après compris", () => {
  assert.deepEqual(detailLines({
    changes: { super_admin: { from: false, to: true }, on_its_probe: { from: ["internal"], to: [] } },
    replaced: ["api_key"], users_added: [], scan_type: "external", template: null,
  }), [
    { label: "Super admin", from: "no", to: "yes" }, { label: "On its probe", from: "internal", to: "none" },
    { label: "Secret replaced", text: "api_key" }, { label: "Scan type", text: "external" },
  ]);
  assert.deepEqual(detailLines({ changes: {} }), [{ label: "Changes", text: "nothing changed" }]);
  assert.deepEqual(detailLines(undefined), []);
  assert.equal(valueText({ days: 2, escalate: true }), "days: 2, escalate: yes");
  assert.equal(valueText(0), "0");
});

test("le résumé dit la raison, sinon le premier changement", () => {
  assert.equal(summaryText({ details: { reason: "wrong password" } }), "wrong password");
  assert.equal(summaryText({ details: { changes: { role: { from: "viewer", to: "admin" }, a: { from: 1, to: 2 } } } }),
               "role: viewer → admin (+1)");
  assert.equal(summaryText({ details: { changes: { networks: { from: null, to: ["10.0.0.0/8"] } } } }), "networks changed");
  assert.equal(summaryText({ details: { profile: "x" } }), "");
});

test("chaque résultat a son libellé, les lignes anciennes aussi", () => {
  assert.equal(outcomeStatus("denied").label, "refused");
  assert.equal(outcomeStatus("").label, "—");
  assert.ok(CATEGORY_LABELS.view && CATEGORY_LABELS.export);
});

test("une alerte se montre comme telle, envoyée ou non", () => {
  assert.equal(itemStatus({ category: "alert", outcome: "success" }).label, "alert");
  assert.equal(itemStatus({ category: "scan", outcome: "success" }).label, "done");
});

test("un canal n'envoie un secret que s'il est saisi", () => {
  assert.deepEqual(channelConfig("webhook", { url: "", secret: " s " }), { secret: "s" });
  assert.deepEqual(channelConfig("email", { smtp_host: " smtp.example ", smtp_port: 25, smtp_pass: "" }),
                   { smtp_host: "smtp.example", smtp_port: "25", smtp_user: "", from_email: "", to_email: "" });
});

test("la durée de conservation se lit en clair", () => {
  assert.equal(keptText(365), "kept for 12 months");
  assert.equal(keptText(90), "kept for 90 days");
  assert.equal(keptText(0), "kept for ever");
});

test("le navigateur se lit sans son identifiant complet", () => {
  const mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko)";
  assert.equal(browserName(`${mac} Chrome/131.0 Safari/537.36`), "Chrome on macOS");
  assert.equal(browserName(`${mac} Chrome/131.0 Safari/537.36 Edg/131.0`), "Edge on macOS");
  assert.equal(browserName("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18 Safari/604"), "Safari on iOS");
  assert.equal(browserName("curl/8.4.0"), "curl/8.4.0");
  assert.equal(browserName(""), "unknown browser");
});

test("une session dit si elle est ouverte, expirée ou terminée et pourquoi", () => {
  assert.equal(sessionStatus({ active: true, current: true }).label, "this session");
  assert.equal(sessionStatus({ active: true }).label, "open");
  assert.equal(sessionStatus({ active: false, ended_at: null }).label, "expired");
  assert.equal(sessionStatus({ active: false, ended_at: "x", end_reason: "revoked" }).label, "ended by a super admin");
  const s = { started_at: "2026-12-20T10:00:00Z", last_seen_at: "2026-12-20T12:05:00Z" };
  assert.equal(sessionLength(s), "2 h 05");
  assert.equal(sessionLength({ ...s, ended_at: "2026-12-20T10:12:00Z" }), "12 min");
});

test("les sessions se cherchent par compte, adresse ou lieu", () => {
  const sessions = [{ email: "lea@acme.example", ip: "203.0.113.9", location: "Paris" }, { email: "tech@msp.example", ip: "198.51.100.7", location: null }];
  assert.equal(filterSessions(sessions, "paris").length, 1);
  assert.equal(filterSessions(sessions, "198.")[0].email, "tech@msp.example");
  assert.equal(filterSessions(sessions, " ").length, 2);
});

test("un moment illisible ne s'affiche pas comme une date", () => {
  assert.equal(momentText(null), "—");
  assert.match(momentText("2026-12-20T12:00:00Z"), /^20 Dec 2026/);
});
