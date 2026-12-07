import React, { useState, useEffect, useCallback, useMemo } from "react";
import { Icons, Sev, Empty } from "./icons.jsx";
import { identitiesApi, isAdmin } from "../api.js";
import { ContextSummary } from "./BusinessContext.jsx";
import { ageText, compareIssues, severityRank } from "./inventoryModel.js";
import {
  ACCOUNT_FILTERS, IDENTITY_RULE_LABELS, compareAccounts, describeAccountChange, exposureTags, filterAccounts,
  isOpenRisk, lastSignIn, methodLabel, mfaState, mfaTone, percentText, riskStateLabel,
} from "./identityModel.js";
import { ChangeList, ErrorLine, IssueList, useDebounced } from "./Inventory.jsx";

// Directory accounts of the client's Entra tenants, collected and audited
// with the Intune connections that opted in ("Directory accounts"): a
// dashboard of the directory, the account list, and each account's page —
// the target of the account alert links (#/c/<client>/identities/<id>).
export function Identities({ accountId, openAccount, closeAccount, openDevice, openDevices }) {
  return accountId != null
    ? <AccountDetail id={accountId} back={closeAccount} openDevice={openDevice}/>
    : <IdentityOverview openAccount={openAccount} openDevices={openDevices}/>;
}

const ruleLabel = (rule) => IDENTITY_RULE_LABELS[rule] || rule;
const plural = (n, word, many = `${word}s`) => `${n} ${n === 1 ? word : many}`;
const TONE_COLOR = { critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--text-3)" };
const MFA_COLOR = { none: "var(--err)", sms: "var(--sev-medium)", strong: "var(--ok)", mfa: "var(--ok)", unknown: "var(--text-3)" };

// ── Dashboard and list ───────────────────────────────────────────────────

function IdentityOverview({ openAccount, openDevices }) {
  const [summary, setSummary] = useState(null);
  const [accounts, setAccounts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState("");
  const [showPolicy, setShowPolicy] = useState(false);
  const search = useDebounced(q.trim());

  const refresh = useCallback(async () => {
    try {
      const [s, list] = await Promise.all([identitiesApi.summary(), identitiesApi.list({ q: search })]);
      setSummary(s);
      setAccounts(list);
      setError("");
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [search]);
  useEffect(() => { refresh(); }, [refresh]);

  const shown = useMemo(() => filterAccounts(accounts, filter).slice().sort(compareAccounts), [accounts, filter]);
  const connections = summary?.connections || [];

  return (
    <>
      <div className="ph">
        <div>
          <h1>Identities</h1>
          <div className="sub">Entra ID accounts of the client, audited after each inventory sync: MFA, administrators, inactivity, passwords, guests and data leaks.</div>
        </div>
        <div className="actions">
          <button className="btn" onClick={refresh}><Icons.Refresh size={14}/> Refresh</button>
          {isAdmin() && <button className="btn" onClick={() => setShowPolicy(true)}><Icons.Settings size={14}/> Audit policy</button>}
        </div>
      </div>

      <ErrorLine error={error}/>

      {!loading && summary && connections.length === 0 ? (
        <div className="card">
          <Empty icon={Icons.Users} title="No directory collected"
                 body={'Tick "Directory accounts" on an Intune connection (Devices > Intune connections), then run a sync: the accounts of the same Entra tenant are collected and audited with the devices.'}
                 action={<button className="btn btn-primary" onClick={openDevices}><Icons.Monitor size={14}/> Open Devices</button>}/>
        </div>
      ) : (
        <>
          {connections.map(c => <CheckStates key={c.id} connection={c}/>)}
          {summary && <DirectoryDashboard summary={summary} setFilter={setFilter}/>}
          <AccountTable accounts={accounts} shown={shown} loading={loading} q={q} setQ={setQ}
                        filter={filter} setFilter={setFilter} openAccount={openAccount}/>
        </>
      )}

      {showPolicy && <AuditPolicyModal close={() => setShowPolicy(false)}/>}
    </>
  );
}

const CHECK_STATES = {
  identity: { ok: null, partial: ["var(--sev-medium)", "Directory partly collected"], error: ["var(--err)", "Directory collection failed"] },
  leaks: { ok: null, partial: ["var(--sev-medium)", "Leak check incomplete"], error: ["var(--err)", "Leak check failed"] },
  protection: { ok: null, no_p2: null, error: ["var(--err)", "Entra ID Protection check failed"] },
};

/** What could not be read or checked on a tenant: said, so that "no issue" is not read as "all clear". */
function CheckStates({ connection: c }) {
  const problems = [
    [CHECK_STATES.identity[c.identity_sync_status], c.identity_sync_message],
    [c.check_leaks ? CHECK_STATES.leaks[c.leak_check_status] : null, c.leak_check_message],
    [CHECK_STATES.protection[c.protection_check_status], c.protection_check_message],
  ].filter(([state]) => state);
  if (problems.length === 0) return null;
  return (
    <div style={{padding: "10px 14px", marginBottom: 12, borderRadius: 8, fontSize: 13, border: "1px solid var(--line)", background: "var(--surface-1)"}}>
      {problems.map(([[color, text], message]) => (
        <div key={text} style={{display: "flex", gap: 8, alignItems: "baseline"}}>
          <Icons.AlertTriangle size={13} color={color}/>
          <span><strong>{c.name}</strong> — {text}{message ? `: ${message}` : ""}</span>
        </div>
      ))}
    </div>
  );
}

function DirectoryDashboard({ summary, setFilter }) {
  const { accounts, mfa, admins, exposure, issues, connections } = summary;
  const leaksMonitored = connections.some(c => c.check_leaks);
  const p2 = connections.some(c => c.entra_p2);
  const audited = connections.map(c => c.last_audit_at).filter(Boolean).sort().pop();
  return (
    <>
      <div className="grid-stat" style={{gridTemplateColumns: "repeat(5, 1fr)", marginTop: 4}}>
        <Tile tone="brand" icon={Icons.Users} label="Accounts" value={accounts.enabled_members}
              delta={`enabled members · ${plural(accounts.guests, "guest")} · ${accounts.disabled} disabled`}/>
        <Tile tone={mfaTone(mfa.percent)} icon={Icons.Lock} label="With MFA" value={percentText(mfa.percent)}
              delta={mfa.unknown ? `${mfa.unknown} unknown (permission or licence)` : `${mfa.without_mfa} without MFA`}
              onClick={() => setFilter("no_mfa")}/>
        <Tile tone={exposure.accounts ? "critical" : "neutral"} icon={Icons.Globe} label="Exposed accounts"
              value={leaksMonitored || p2 ? exposure.accounts : "—"}
              delta={leaksMonitored || p2 ? `${percentText(exposure.percent)} of enabled members` : "leak checks not enabled"}
              onClick={() => setFilter("exposed")}/>
        <Tile tone={admins.without_mfa ? "critical" : "neutral"} icon={Icons.Shield} label="Administrators"
              value={admins.known ? admins.total : "—"}
              delta={admins.known ? `${plural(admins.global, "Global Admin")} · ${admins.without_mfa} without MFA` : "roles not readable (Directory.Read.All)"}
              onClick={() => setFilter("admins")}/>
        <Tile tone={issues.critical ? "critical" : issues.high ? "high" : "neutral"} icon={Icons.AlertTriangle} label="Critical accounts"
              value={issues.critical} delta={`${issues.high} high · ${issues.with_issues} with issues`}
              onClick={() => setFilter("critical")}/>
      </div>

      <div className="grid-2-eq" style={{marginBottom: 16}}>
        <div className="card">
          <div className="card-head"><span className="card-title">MFA of enabled members</span></div>
          <div className="card-body">
            <Breakdown parts={[
              ["Phishing-resistant (FIDO2, certificate)", mfa.phishing_resistant, "var(--ok)"],
              ["Other MFA", mfa.with_mfa - mfa.phishing_resistant - mfa.sms_only, "var(--brand)"],
              ["SMS or call only", mfa.sms_only, "var(--sev-medium)"],
              ["No MFA", mfa.without_mfa, "var(--err)"],
              ["Unknown", mfa.unknown, "var(--line-bright)"],
            ]}/>
          </div>
        </div>
        <div className="card">
          <div className="card-head"><span className="card-title">Leak exposure</span></div>
          <div className="card-body" style={{fontSize: 13}}>
            {!leaksMonitored && !p2 ? (
              <div className="muted">No leak check runs for this client: tick "Data leaks" on its Intune connection (providers set in Root), or give its tenant Entra ID P2 for the credentials Microsoft finds in leaks.</div>
            ) : (
              <dl className="dl" style={{gridTemplateColumns: "1fr auto"}}>
                <dt>Valid password found by Microsoft (Entra ID P2)</dt><dd className="mono">{p2 ? exposure.entra_detections : "no P2"}</dd>
                <dt>Credentials stolen by an infostealer</dt><dd className="mono">{leaksMonitored ? exposure.infostealer : "—"}</dd>
                <dt>Password or hash leaked</dt><dd className="mono">{exposure.with_password}</dd>
                <dt>Leaked addresses with no account</dt><dd className="mono">{leaksMonitored ? exposure.addresses_without_account : "—"}</dd>
              </dl>
            )}
            {audited && <div className="muted" style={{fontSize: 11.5, marginTop: 10}}><Icons.Clock size={11}/> Last audit {ageText(audited)}</div>}
          </div>
        </div>
      </div>
    </>
  );
}

function Tile({ tone, icon: I, label, value, delta, onClick }) {
  return (
    <div className={`stat ${tone}`} onClick={onClick} style={onClick ? {cursor: "pointer"} : undefined}>
      <div className="accent-bar"/>
      <div className="label"><I size={12}/> {label}</div>
      <div className="value">{value}</div>
      <div className="delta flat">{delta}</div>
    </div>
  );
}

function Breakdown({ parts }) {
  const total = parts.reduce((sum, [, n]) => sum + Math.max(n || 0, 0), 0);
  if (!total) return <div className="muted" style={{fontSize: 13}}>No enabled member account.</div>;
  return (
    <>
      <div style={{display: "flex", height: 10, borderRadius: 5, overflow: "hidden", background: "var(--surface-2)", marginBottom: 12}}>
        {parts.filter(([, n]) => n > 0).map(([name, n, color]) => (
          <div key={name} title={`${name}: ${n}`} style={{width: `${(100 * n) / total}%`, background: color}}/>
        ))}
      </div>
      <div style={{display: "grid", gridTemplateColumns: "1fr auto", gap: "4px 12px", fontSize: 12.5}}>
        {parts.map(([name, n, color]) => (
          <React.Fragment key={name}>
            <span><span style={{display: "inline-block", width: 8, height: 8, borderRadius: 2, background: color, marginRight: 8}}/>{name}</span>
            <span className="mono">{n}</span>
          </React.Fragment>
        ))}
      </div>
    </>
  );
}

function AccountTable({ accounts, shown, loading, q, setQ, filter, setFilter, openAccount }) {
  return (
    <>
      <div style={{display: "flex", gap: 10, alignItems: "center", marginBottom: 12, flexWrap: "wrap"}}>
        <div className="field" style={{maxWidth: 300, flex: 1}}>
          <Icons.Search size={14} className="icon"/>
          <input placeholder="Search name, address, alias…" value={q} onChange={e => setQ(e.target.value)}/>
        </div>
        <select className="form-input" style={{width: 190}} value={filter} onChange={e => setFilter(e.target.value)}>
          {ACCOUNT_FILTERS.map(f => <option key={f.id} value={f.id}>{f.label}</option>)}
        </select>
        <span style={{marginLeft: "auto", fontSize: 12, color: "var(--text-3)"}}>{shown.length} of {accounts.length}</span>
      </div>
      <div className="card">
        <div className="card-body flush">
          {loading && accounts.length === 0 ? (
            <div style={{padding: 40, textAlign: "center", color: "var(--text-3)"}}>Loading accounts…</div>
          ) : shown.length === 0 ? (
            <Empty icon={Icons.Search} title="No account matches" body="Change the search or the filter."/>
          ) : (
            <table className="tbl">
              <thead><tr>
                <th>Account</th><th style={{width: 150}}>MFA</th><th>Roles</th><th>Leaks</th>
                <th style={{width: 120}}>Issues</th><th style={{width: 120}}>Last sign-in</th>
              </tr></thead>
              <tbody>
                {shown.map(a => <AccountRow key={a.id} account={a} open={() => openAccount(a.id)}/>)}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </>
  );
}

function AccountRow({ account: a, open }) {
  const mfa = mfaState(a);
  const signIn = lastSignIn(a);
  const roles = a.roles == null ? null : a.roles.map(r => r.name);
  return (
    <tr className="clickable" onClick={open}>
      <td>
        <div style={{color: "var(--text-0)", fontWeight: 500, display: "flex", gap: 6, alignItems: "center"}}>
          {a.display_name || a.user_principal_name}
          {a.account_type === "guest" && <span className="tag">guest</span>}
          {!a.enabled && <span className="tag">disabled</span>}
        </div>
        <div className="muted mono" style={{fontSize: 11}}>{a.user_principal_name}</div>
      </td>
      <td style={{fontSize: 12.5, color: MFA_COLOR[mfa.state]}}>{a.account_type === "guest" && mfa.state === "unknown" ? <span className="muted">home tenant</span> : mfa.label}</td>
      <td style={{fontSize: 12, color: "var(--text-2)"}}>
        {roles == null ? <span className="muted">unknown</span> : roles.length ? roles.slice(0, 2).join(", ") + (roles.length > 2 ? ` +${roles.length - 2}` : "") : "—"}
      </td>
      <td>
        <div style={{display: "flex", gap: 4, flexWrap: "wrap"}}>
          {exposureTags(a).map(t => <span key={t.id} className="tag" style={{color: TONE_COLOR[t.tone], borderColor: TONE_COLOR[t.tone]}}>{t.label}</span>)}
        </div>
      </td>
      <td>
        {a.issue_count > 0
          ? <span style={{display: "inline-flex", gap: 8, alignItems: "center"}}><Sev s={a.highest_severity}/><span className="mono" style={{fontSize: 12}}>{a.issue_count}</span></span>
          : <span style={{color: "var(--ok)", fontSize: 12}}><Icons.Check size={12}/> None</span>}
      </td>
      <td className="muted" style={{fontSize: 12}}>{signIn == null ? "unknown" : ageText(signIn)}</td>
    </tr>
  );
}

// ── Account page ─────────────────────────────────────────────────────────

function AccountDetail({ id, back, openDevice }) {
  const [account, setAccount] = useState(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState("issues");

  useEffect(() => {
    let cancelled = false;
    setAccount(null);
    identitiesApi.get(id)
      .then(a => { if (!cancelled) { setAccount(a); setError(""); } })
      .catch(e => { if (!cancelled) setError(e.message); });
    return () => { cancelled = true; };
  }, [id]);

  if (error) {
    return (
      <>
        <button className="btn btn-ghost btn-sm" onClick={back}><Icons.ChevronLeft size={14}/> Identities</button>
        <div className="card" style={{marginTop: 14}}><Empty icon={Icons.AlertTriangle} title="Account unavailable" body={error}/></div>
      </>
    );
  }
  if (!account) return <div style={{padding: 60, textAlign: "center", color: "var(--text-3)"}}>Loading account…</div>;

  const issues = account.issues.slice().sort(compareIssues);
  const worst = issues.reduce((w, i) => (w == null || severityRank(i.severity) < severityRank(w) ? i.severity : w), null);
  const detections = account.credential_detections || [];
  const leakCount = account.leaks.length + detections.length;
  const tabs = [
    ["issues", `Issues (${issues.length})`],
    ["security", "Sign-in security"],
    ["leaks", `Leaks (${leakCount})`],
    ["devices", `Devices (${account.devices.length})`],
    ["details", "Details"],
    ["history", `History (${account.changes.length})`],
  ];
  const signIn = lastSignIn(account);

  return (
    <>
      <button className="btn btn-ghost btn-sm" onClick={back} style={{marginBottom: 10}}><Icons.ChevronLeft size={14}/> Identities</button>
      <div className="ph">
        <div>
          <h1 style={{display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap"}}>
            {account.display_name || account.user_principal_name}
            {worst && <Sev s={worst}/>}
            {account.is_admin && <span className="tag brand">admin</span>}
            {account.account_type === "guest" && <span className="tag">guest</span>}
            {!account.enabled && <span className="tag">disabled</span>}
            {account.removed_at && <span className="tag">deleted</span>}
          </h1>
          <div className="sub">
            {account.user_principal_name}
            {account.job_title ? ` · ${account.job_title}` : ""}
            {` · last sign-in ${signIn == null ? "unknown" : ageText(signIn)}`}
          </div>
        </div>
        <div className="actions">
          <ContextSummary kind="account" id={account.id} title={account.display_name || account.user_principal_name}/>
        </div>
      </div>

      <div style={{display: "flex", gap: 0, margin: "8px 0 16px", borderBottom: "1px solid var(--line)", flexWrap: "wrap"}}>
        {tabs.map(([k, l]) => (
          <button key={k} onClick={() => setTab(k)} style={{
            padding: "10px 14px", fontSize: 13, fontWeight: 500,
            color: tab === k ? "var(--text-0)" : "var(--text-3)",
            borderBottom: tab === k ? "2px solid var(--brand)" : "2px solid transparent", marginBottom: -1,
          }}>{l}</button>
        ))}
      </div>

      {tab === "issues" && <IssueList issues={issues} audited={!!account.last_audit_at} label={ruleLabel}
                                      empty={["No issue on this account", "MFA, activity, password and leaks were fine at the last audit — for what could be read."]}
                                      notAudited="Run an inventory sync to audit this account."/>}
      {tab === "security" && <SignInSecurity account={account}/>}
      {tab === "leaks" && <AccountLeaks leaks={account.leaks} detections={detections}/>}
      {tab === "devices" && <AccountDevices devices={account.devices} openDevice={openDevice}/>}
      {tab === "details" && <AccountProperties account={account}/>}
      {tab === "history" && <ChangeList changes={account.changes} describe={describeAccountChange}/>}
    </>
  );
}

function SignInSecurity({ account: a }) {
  const mfa = mfaState(a);
  return (
    <div className="grid-2-eq">
      <div className="card">
        <div className="card-head"><span className="card-title">MFA</span><span style={{fontSize: 12.5, color: MFA_COLOR[mfa.state]}}>{mfa.label}</span></div>
        <div className="card-body" style={{fontSize: 13}}>
          {a.auth_methods == null ? (
            <div className="muted">{a.account_type === "guest"
              ? "A guest registers its methods in its own organisation: they cannot be read here."
              : "The methods could not be read: grant AuditLog.Read.All (Entra ID P1) or UserAuthenticationMethod.Read.All to the application."}</div>
          ) : a.auth_methods.length === 0 ? (
            <div style={{color: "var(--err)"}}>No method registered besides the password.</div>
          ) : (
            <ul style={{margin: 0, paddingLeft: 18, lineHeight: 1.8}}>
              {a.auth_methods.map(m => <li key={m}>{methodLabel(m)}</li>)}
            </ul>
          )}
        </div>
      </div>
      <div className="card">
        <div className="card-head"><span className="card-title">Admin roles</span></div>
        <div className="card-body" style={{fontSize: 13}}>
          {a.roles == null ? <div className="muted">Roles could not be read (grant Directory.Read.All). Roles only eligible through PIM are not listed.</div>
            : a.roles.length === 0 ? <div className="muted">No directory role.</div>
            : <ul style={{margin: 0, paddingLeft: 18, lineHeight: 1.8}}>{a.roles.map(r => <li key={r.template_id}>{r.name}</li>)}</ul>}
        </div>
      </div>
    </div>
  );
}

function AccountLeaks({ leaks, detections }) {
  if (leaks.length === 0 && detections.length === 0) {
    return <div className="card"><Empty icon={Icons.Check} title="No known leak" body="None of the account's addresses is in the leaks found so far, and Microsoft reported no leaked credentials — when these checks run for this client."/></div>;
  }
  return (
    <div style={{display: "flex", flexDirection: "column", gap: 16}}>
      {detections.length > 0 && (
        <div className="card">
          <div className="card-head"><span className="card-title">Leaked credentials found by Microsoft (Entra ID Protection)</span></div>
          <div className="card-body flush">
            <table className="tbl">
              <thead><tr><th>Detected</th><th>Leak found</th><th>State</th><th>Level</th><th>Detail</th></tr></thead>
              <tbody>
                {detections.map(d => (
                  <tr key={d.id}>
                    <td className="mono" style={{fontSize: 12}}>{d.detected_at ? new Date(d.detected_at).toLocaleDateString() : "—"}</td>
                    <td className="mono" style={{fontSize: 12}}>{d.activity_at ? new Date(d.activity_at).toLocaleDateString() : "—"}</td>
                    <td style={{fontSize: 12.5, color: isOpenRisk(d.risk_state) ? "var(--err)" : "var(--ok)"}}>{riskStateLabel(d.risk_state)}</td>
                    <td style={{fontSize: 12.5}}>{d.risk_level || "—"}</td>
                    <td className="muted" style={{fontSize: 12}}>{d.risk_detail && d.risk_detail !== "none" ? d.risk_detail : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      {leaks.length > 0 && (
        <div className="card">
          <div className="card-head"><span className="card-title">Data leaks and infostealer logs</span></div>
          <div className="card-body flush">
            <table className="tbl">
              <thead><tr><th>Leak</th><th>Address</th><th>Leaked on</th><th>Password</th><th>Data</th></tr></thead>
              <tbody>
                {leaks.map(l => (
                  <tr key={`${l.source}-${l.leak}-${l.email}`}>
                    <td>
                      <div style={{color: "var(--text-0)", display: "flex", gap: 6, alignItems: "center"}}>
                        {l.title}{l.kind === "stealer_log" && <span className="tag" style={{color: "var(--sev-critical)", borderColor: "var(--sev-critical)"}}>infostealer</span>}
                      </div>
                      <div className="muted" style={{fontSize: 11}}>{l.source}{l.first_seen_at ? ` · found ${ageText(l.first_seen_at)}` : ""}</div>
                    </td>
                    <td className="mono" style={{fontSize: 12}}>{l.email}</td>
                    <td className="mono" style={{fontSize: 12}}>{l.leaked_on || "—"}</td>
                    <td style={{fontSize: 12.5, color: l.password_exposed ? "var(--err)" : "var(--text-2)"}}>
                      {l.password_exposed == null ? "not said" : l.password_exposed ? "yes" : "no"}
                    </td>
                    <td className="muted" style={{fontSize: 12}}>
                      {l.kind === "stealer_log" && l.websites.length ? `Captured for ${l.websites.slice(0, 5).join(", ")}${l.websites.length > 5 ? ` +${l.websites.length - 5}` : ""}`
                        : l.data_classes.join(", ") || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      <div className="muted" style={{fontSize: 11.5}}>No password is ever stored: only whether the leak exposed one. Breach data from Have I Been Pwned (CC BY 4.0).</div>
    </div>
  );
}

function AccountDevices({ devices, openDevice }) {
  if (devices.length === 0) {
    return <div className="card"><Empty icon={Icons.Monitor} title="No Intune device" body="No managed device names this account as its user."/></div>;
  }
  return (
    <div className="card"><div className="card-body flush">
      <table className="tbl">
        <thead><tr><th>Device</th><th style={{width: 160}}>Platform</th></tr></thead>
        <tbody>
          {devices.map(d => (
            <tr key={d.id} className="clickable" onClick={() => openDevice(d.id)}>
              <td style={{color: "var(--text-0)"}}><Icons.Monitor size={12}/> {d.name}</td>
              <td className="muted" style={{fontSize: 12}}>{d.platform}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div></div>
  );
}

function AccountProperties({ account: a }) {
  const date = v => (v ? new Date(v).toLocaleString() : "—");
  const rows = [
    ["Sign-in name (UPN)", a.user_principal_name],
    ["Mail", a.mail || "—"],
    ["Aliases", a.aliases.length ? a.aliases.join(", ") : "—"],
    ["Type", `${a.account_type}${a.synced_from_on_premises ? ", synchronised from Active Directory" : ""}`],
    ["Enabled", a.enabled ? "Yes" : "No"],
    ["Department", a.department || "—"],
    ["Job title", a.job_title || "—"],
    ["Created", date(a.created_at)],
    ["Last successful sign-in", a.sign_ins_known === false ? "unknown (needs Entra ID P1 and AuditLog.Read.All)" : date(a.last_successful_sign_in_at)],
    ["Last interactive sign-in", a.sign_ins_known === false ? "unknown" : date(a.last_sign_in_at)],
    ["Last non-interactive sign-in", a.sign_ins_known === false ? "unknown" : date(a.last_non_interactive_sign_in_at)],
    ["Password last changed", date(a.password_changed_at)],
    ["Password never expires", a.password_never_expires == null ? "unknown" : a.password_never_expires ? "Yes" : "No"],
    ["First seen", date(a.first_seen_at)],
    ["Directory id", a.external_id],
  ];
  return (
    <div className="card"><div className="card-body">
      <dl className="dl" style={{gridTemplateColumns: "220px 1fr"}}>
        {rows.map(([k, v]) => <React.Fragment key={k}><dt>{k}</dt><dd>{v}</dd></React.Fragment>)}
      </dl>
    </div></div>
  );
}

// ── Audit policy (client admins) ─────────────────────────────────────────

const POLICY_FIELDS = [
  ["inactive_days", "Inactive account after (days)", "An enabled member account with no sign-in for that long."],
  ["password_max_age_days", "Password too old after (days)", "Microsoft no longer recommends periodic changes; this flags very old passwords only."],
  ["guest_inactive_days", "Inactive guest after (days)", ""],
  ["guest_unused_days", "Unused invitation after (days)", "A guest who never signed in since the invitation."],
  ["max_global_admins", "Global Administrators allowed", "Microsoft recommends fewer than 5."],
];

function AuditPolicyModal({ close }) {
  const [policy, setPolicy] = useState(null);
  const [emergency, setEmergency] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    identitiesApi.getPolicy()
      .then(p => { setPolicy(p); setEmergency(p.emergency_accounts.join("\n")); })
      .catch(e => setError(e.message));
  }, []);

  const save = async (e) => {
    e.preventDefault();
    setSaving(true); setError("");
    try {
      await identitiesApi.savePolicy({
        ...Object.fromEntries(POLICY_FIELDS.map(([k]) => [k, Number(policy[k])])),
        emergency_accounts: emergency.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean),
      });
      close();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <div className="drawer-backdrop" onClick={close}/>
      <div className="modal" style={{maxWidth: 560}}>
        <div className="drawer-head">
          <Icons.Settings size={16} color="var(--brand)"/>
          <span style={{fontSize: 14, fontWeight: 600, color: "var(--text-0)"}}>Account audit policy</span>
          <button className="btn btn-ghost btn-icon btn-sm" onClick={close} style={{marginLeft: "auto"}}><Icons.X size={14}/></button>
        </div>
        <form onSubmit={save} style={{padding: "16px 24px 24px", display: "flex", flexDirection: "column", gap: 12, maxHeight: "75vh", overflowY: "auto"}}>
          <ErrorLine error={error}/>
          {!policy ? <div className="muted">Loading…</div> : (
            <>
              {POLICY_FIELDS.map(([k, labelText, hint]) => (
                <label key={k} style={{display: "grid", gridTemplateColumns: "1fr 110px", gap: 10, alignItems: "center", fontSize: 13}}>
                  <span>{labelText}{hint && <div className="muted" style={{fontSize: 11.5}}>{hint}</div>}</span>
                  <input className="form-input" type="number" min={1} required value={policy[k]}
                         onChange={e => setPolicy(p => ({ ...p, [k]: e.target.value }))}/>
                </label>
              ))}
              <label style={{fontSize: 13, display: "flex", flexDirection: "column", gap: 6}}>
                <span>Emergency access ("break glass") accounts
                  <div className="muted" style={{fontSize: 11.5}}>Their UPNs, one per line. Empty: recognised by their name (breakglass, emergency…).</div>
                </span>
                <textarea className="form-input" rows={3} value={emergency} onChange={e => setEmergency(e.target.value)}
                          placeholder="breakglass1@contoso.onmicrosoft.com" style={{fontFamily: "var(--mono, monospace)", fontSize: 12}}/>
              </label>
              <div className="muted" style={{fontSize: 11.5}}>Applied at the next inventory sync.</div>
              <div style={{display: "flex", justifyContent: "flex-end", gap: 8}}>
                <button type="button" className="btn" onClick={close}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={saving}>{saving ? "Saving…" : "Save"}</button>
              </div>
            </>
          )}
        </form>
      </div>
    </>
  );
}
