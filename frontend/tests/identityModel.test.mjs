// Identities page helpers: MFA states, leak tags, filters and order.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  compareAccounts, describeAccountChange, exposureTags, filterAccounts, isOpenRisk, lastSignIn, methodLabel,
  mfaState, mfaTone, percentText,
} from "../src/design/identityModel.js";

const account = (values = {}) => ({
  user_principal_name: "a@contoso.com", enabled: true, account_type: "member", auth_methods: ["authenticator_app"],
  mfa_registered: true, is_admin: false, issue_count: 0, highest_severity: null, leak_count: 0,
  password_leaked: false, infostealer: false, entra_leaked_credentials: false, sign_ins_known: true, ...values,
});

test("l'état MFA distingue aucun, SMS seul, résistant au phishing et inconnu", () => {
  assert.equal(mfaState(account()).state, "mfa");
  assert.equal(mfaState(account({ auth_methods: [] })).state, "none");
  assert.equal(mfaState(account({ auth_methods: ["email", "security_question"] })).state, "none");
  assert.equal(mfaState(account({ auth_methods: ["phone"] })).state, "sms");
  assert.equal(mfaState(account({ auth_methods: ["phone", "fido2"] })).state, "strong");
  assert.equal(mfaState(account({ auth_methods: ["phone", "authenticator_app"] })).state, "mfa");
  assert.equal(mfaState(account({ auth_methods: null, mfa_registered: null })).state, "unknown");
  assert.equal(mfaState(account({ auth_methods: null, mfa_registered: true })).state, "mfa");
});

test("un compte dont le MFA est inconnu n'est pas compté sans MFA", () => {
  const accounts = [account({ auth_methods: null, mfa_registered: null }), account({ auth_methods: [] }),
                    account({ auth_methods: [], account_type: "guest" }), account({ auth_methods: [], enabled: false })];

  assert.equal(filterAccounts(accounts, "no_mfa").length, 1);
});

test("les fuites d'un compte sont étiquetées de la pire à la moindre", () => {
  assert.deepEqual(exposureTags(account()), []);
  assert.deepEqual(exposureTags(account({ leak_count: 1 })).map(t => t.label), ["1 leak"]);
  assert.deepEqual(exposureTags(account({ leak_count: 3, password_leaked: true, infostealer: true, entra_leaked_credentials: true }))
    .map(t => t.id), ["entra", "stealer", "password"]);
});

test("les filtres de la liste", () => {
  const accounts = [
    account({ user_principal_name: "admin@x", is_admin: true, highest_severity: "critical", issue_count: 2 }),
    account({ user_principal_name: "sms@x", auth_methods: ["phone"] }),
    account({ user_principal_name: "leak@x", leak_count: 2 }),
    account({ user_principal_name: "guest@x", account_type: "guest", is_admin: null }),
    account({ user_principal_name: "off@x", enabled: false }),
  ];
  const names = (f) => filterAccounts(accounts, f).map(a => a.user_principal_name);

  assert.deepEqual(names("admins"), ["admin@x"]);
  assert.deepEqual(names("critical"), ["admin@x"]);
  assert.deepEqual(names("issues"), ["admin@x"]);
  assert.deepEqual(names("sms"), ["sms@x"]);
  assert.deepEqual(names("exposed"), ["leak@x"]);
  assert.deepEqual(names("guests"), ["guest@x"]);
  assert.deepEqual(names("disabled"), ["off@x"]);
  assert.equal(names("").length, 5);
  assert.equal(names("unknown-filter").length, 5);
});

test("les comptes les plus exposés d'abord", () => {
  const sorted = [
    account({ user_principal_name: "b@x" }),
    account({ user_principal_name: "leak@x", leak_count: 1 }),
    account({ user_principal_name: "high@x", highest_severity: "high", issue_count: 1 }),
    account({ user_principal_name: "crit@x", highest_severity: "critical", issue_count: 1 }),
    account({ user_principal_name: "a@x" }),
  ].sort(compareAccounts).map(a => a.user_principal_name);

  assert.deepEqual(sorted, ["crit@x", "high@x", "leak@x", "a@x", "b@x"]);
});

test("la dernière connexion est inconnue quand elle n'a pas pu être lue", () => {
  assert.equal(lastSignIn(account({ sign_ins_known: false, last_sign_in_at: "2026-12-01" })), null);
  assert.equal(lastSignIn(account({ last_sign_in_at: "2026-11-01", last_non_interactive_sign_in_at: "2026-12-01" })), "2026-12-01");
  assert.equal(lastSignIn(account({ last_successful_sign_in_at: "2026-10-01", last_sign_in_at: "2026-12-01" })), "2026-10-01");
  assert.equal(lastSignIn(account()), "");
});

test("la part de MFA et sa couleur", () => {
  assert.equal(percentText(null), "—");
  assert.equal(percentText(67), "67 %");
  assert.deepEqual([mfaTone(null), mfaTone(100), mfaTone(95), mfaTone(60)], ["neutral", "ok", "medium", "critical"]);
});

test("le journal d'un compte se lit en clair", () => {
  assert.equal(describeAccountChange({ kind: "auth_method_added", subject: "fido2" }), "MFA method added: FIDO2 key / passkey");
  assert.equal(describeAccountChange({ kind: "role_assigned", subject: "Global Administrator" }), "Role assigned: Global Administrator");
  assert.equal(describeAccountChange({ kind: "upn_changed", subject: "x", before: "a@x", after: "b@x" }), "Sign-in name changed: a@x → b@x");
  assert.equal(describeAccountChange({ kind: "new_kind", subject: "s" }), "new_kind: s");
  assert.equal(methodLabel("unknown_method"), "unknown_method");
});

test("une détection Entra est ouverte tant qu'elle est à risque", () => {
  assert.deepEqual(["atRisk", "confirmedCompromised", "remediated", "dismissed"].map(isOpenRisk), [true, true, false, false]);
});
