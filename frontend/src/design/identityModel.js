// Directory accounts (Entra ID) — pure helpers of the Identities page (no
// React, no fetch), tested under `node --test` (frontend/tests/).
//
// The backend says "unknown" with null (no licence, missing permission):
// these helpers keep it apart from "no", so an account whose MFA could not
// be read never shows as unprotected — nor as protected.

import { severityRank } from "./inventoryModel.js";

// ── Authentication methods ───────────────────────────────────────────────
// Mirrors app/identity/domain.py (AuthMethod, second factors).
export const METHOD_LABELS = {
  authenticator_app: "Authenticator app",
  phone: "Phone (SMS / call)",
  software_otp: "Software OTP",
  hardware_otp: "Hardware OTP token",
  fido2: "FIDO2 key / passkey",
  windows_hello: "Windows Hello",
  platform_credential: "macOS platform credential",
  certificate: "Certificate",
  email: "Email (password reset)",
  temporary_access_pass: "Temporary Access Pass",
  security_question: "Security questions",
  external: "External MFA",
  other: "Other",
};
const SECOND_FACTORS = new Set([
  "authenticator_app", "phone", "software_otp", "hardware_otp", "fido2", "windows_hello",
  "platform_credential", "certificate", "external",
]);
const PHISHING_RESISTANT = new Set(["fido2", "certificate"]);

export function methodLabel(method) {
  return METHOD_LABELS[method] || method;
}

/**
 * The account's MFA at a glance: {state, label}. state is "unknown",
 * "none", "sms" (phone only), "strong" (phishing resistant) or "mfa".
 */
export function mfaState(account) {
  const methods = account?.auth_methods;
  if (methods == null) {
    if (account?.mfa_registered === true) return { state: "mfa", label: "Registered" };
    return { state: "unknown", label: "Unknown" };
  }
  const factors = methods.filter(m => SECOND_FACTORS.has(m));
  if (factors.length === 0) return { state: "none", label: "None" };
  if (factors.some(m => PHISHING_RESISTANT.has(m))) return { state: "strong", label: "Phishing-resistant" };
  if (factors.every(m => m === "phone")) return { state: "sms", label: "SMS / call only" };
  return { state: "mfa", label: "Yes" };
}

// ── Leaks ────────────────────────────────────────────────────────────────

/** What the leaks say about a list row, worst first; [] when none. */
export function exposureTags(account) {
  const tags = [];
  if (account?.entra_leaked_credentials) tags.push({ id: "entra", label: "Valid password leaked", tone: "critical" });
  if (account?.infostealer) tags.push({ id: "stealer", label: "Infostealer", tone: "critical" });
  if (account?.password_leaked) tags.push({ id: "password", label: "Password leaked", tone: "high" });
  else if (account?.leak_count > 0) tags.push({ id: "address", label: `${account.leak_count} leak${account.leak_count === 1 ? "" : "s"}`, tone: "low" });
  return tags;
}

export function isExposed(account) {
  return exposureTags(account).length > 0;
}

// ── List ─────────────────────────────────────────────────────────────────
export const ACCOUNT_FILTERS = [
  { id: "", label: "All accounts" },
  { id: "issues", label: "With issues" },
  { id: "critical", label: "Critical issues" },
  { id: "no_mfa", label: "Without MFA" },
  { id: "sms", label: "SMS-only MFA" },
  { id: "admins", label: "Admin roles" },
  { id: "exposed", label: "Exposed in leaks" },
  { id: "guests", label: "Guests" },
  { id: "disabled", label: "Disabled" },
];

/** Accounts matching one of ACCOUNT_FILTERS. */
export function filterAccounts(accounts, filter) {
  const keep = {
    "": () => true,
    issues: a => a.issue_count > 0,
    critical: a => a.highest_severity === "critical",
    no_mfa: a => a.enabled && a.account_type !== "guest" && mfaState(a).state === "none",
    sms: a => mfaState(a).state === "sms",
    admins: a => a.is_admin === true,
    exposed: isExposed,
    guests: a => a.account_type === "guest",
    disabled: a => !a.enabled,
  }[filter || ""] || (() => true);
  return accounts.filter(keep);
}

/** Most exposed accounts first: worst issue, then issue count, then name. */
export function compareAccounts(a, b) {
  return (
    severityRank(a.highest_severity) - severityRank(b.highest_severity) ||
    (b.issue_count || 0) - (a.issue_count || 0) ||
    Number(isExposed(b)) - Number(isExposed(a)) ||
    (a.user_principal_name || "").localeCompare(b.user_principal_name || "")
  );
}

/** Last sign-in shown on the list: null when it could not be read. */
export function lastSignIn(account) {
  if (account?.sign_ins_known === false) return null;
  const dates = [account?.last_successful_sign_in_at, account?.last_sign_in_at, account?.last_non_interactive_sign_in_at]
    .filter(Boolean).sort();
  return account?.last_successful_sign_in_at || dates[dates.length - 1] || "";
}

// ── Dashboard ────────────────────────────────────────────────────────────

/** "67 %" or "—" when unknown. */
export function percentText(value) {
  return value == null ? "—" : `${value} %`;
}

/** Tone of the MFA share: below 90 % of the accounts is a problem. */
export function mfaTone(percent) {
  if (percent == null) return "neutral";
  if (percent >= 98) return "ok";
  return percent >= 90 ? "medium" : "critical";
}

// ── Account page ─────────────────────────────────────────────────────────
export const IDENTITY_RULE_LABELS = {
  admin_without_mfa: "Admin without MFA",
  user_without_mfa: "No MFA",
  mfa_sms_only: "SMS-only MFA",
  account_inactive: "Inactive account",
  password_not_changed: "Old password",
  password_never_expires: "Password never expires",
  guest_privileged: "Privileged guest",
  guest_never_used: "Unused guest",
  guest_inactive: "Inactive guest",
  too_many_global_admins: "Global Administrators",
  emergency_account_missing: "Emergency account",
  emergency_account_misconfigured: "Emergency account",
  entra_leaked_credentials: "Entra ID Protection",
  infostealer_credentials: "Infostealer",
  account_in_breach: "Data breach",
  leaked_addresses_without_account: "Leaked addresses",
};

// Mirrors app/identity/changes.py (AccountChangeKind).
export function describeAccountChange(change) {
  const { kind, subject, before, after } = change;
  switch (kind) {
    case "account_added": return "Account created (first seen)";
    case "account_removed": return "Account deleted from the directory";
    case "account_enabled": return "Account enabled";
    case "account_disabled": return "Account disabled";
    case "upn_changed": return `Sign-in name changed: ${before || "?"} → ${after || "?"}`;
    case "password_changed": return "Password changed";
    case "auth_method_added": return `MFA method added: ${methodLabel(subject)}`;
    case "auth_method_removed": return `MFA method removed: ${methodLabel(subject)}`;
    case "role_assigned": return `Role assigned: ${subject}`;
    case "role_removed": return `Role removed: ${subject}`;
    default: return `${kind}: ${subject}`;
  }
}

// Entra ID Protection risk states (Graph riskDetection.riskState).
const RISK_STATES = {
  atRisk: "At risk", confirmedCompromised: "Confirmed compromised", remediated: "Remediated",
  dismissed: "Dismissed", confirmedSafe: "Confirmed safe", none: "None",
};

export function riskStateLabel(state) {
  return RISK_STATES[state] || state || "—";
}

export function isOpenRisk(state) {
  return state === "atRisk" || state === "confirmedCompromised";
}
