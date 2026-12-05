import React, { useEffect, useState } from "react";
import { Icons } from "./icons.jsx";
import { leakSourcesApi } from "../api.js";

// Root: the leak providers' keys — the MSP's own subscriptions, shared by
// every client like the CVE data. Keys are write-only: the page only knows
// which are set. A client's domains are searched only when its Intune
// connection ticks "Data leaks".

// [request field, stored name, label]
const HIBP_FIELD = ["hibp_api_key", "hibp_api_key", "API key"];
const HIBP_HINT = "From haveibeenpwned.com/API/Key — a paid subscription (Pro or above for infostealer logs).";
// h8mail's providers, named as in its configuration file (backend: app/identity/leaks/h8mail.py PROVIDER_KEYS).
const H8MAIL_PROVIDERS = [
  ["Snusbase", [["snusbase_token", "snusbase_token", "API token"]]],
  ["DeHashed", [["dehashed_email", "dehashed_email", "Account email"], ["dehashed_key", "dehashed_key", "API key"]]],
  ["Leak-Lookup", [["leak_lookup_priv", "leak-lookup_priv", "Private API key"]]],
  ["BreachDirectory", [["breachdirectory_user", "breachdirectory_user", "User"], ["breachdirectory_pass", "breachdirectory_pass", "Password"]]],
];

export function LeakSources() {
  const [configured, setConfigured] = useState(null);
  const [values, setValues] = useState({});
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(null);
  const [check, setCheck] = useState(null);

  useEffect(() => { leakSourcesApi.get().then(setConfigured).catch(e => setError(e.message)); }, []);

  const isSet = (stored) => (stored === "hibp_api_key" ? configured?.hibp : configured?.h8mail?.[stored]);

  const save = async (changes, message) => {
    setBusy("save"); setError(""); setNotice("");
    try {
      setConfigured(await leakSourcesApi.save(changes));
      setValues({});
      setCheck(null);
      setNotice(message);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(null);
    }
  };
  const typed = Object.fromEntries(Object.entries(values).filter(([, v]) => v.trim()));

  const runCheck = async () => {
    setBusy("check"); setError("");
    try { setCheck(await leakSourcesApi.check()); }
    catch (e) { setError(e.message); }
    finally { setBusy(null); }
  };

  const field = ([name, stored, labelText], hint) => (
    <KeyField key={name} label={labelText} hint={hint} set={!!isSet(stored)} value={values[name] || ""}
              onChange={v => setValues(old => ({ ...old, [name]: v }))}
              onRemove={() => save({ [name]: "" }, `${labelText} removed.`)} disabled={busy != null}/>
  );

  return (
    <>
      <div className="ph">
        <div>
          <h1>Leak sources</h1>
          <div className="sub">The MSP's leak provider subscriptions, shared by every client. A client's mail domains are searched only when its Intune connection has "Data leaks" ticked.</div>
        </div>
        <div className="actions">
          <button className="btn" onClick={runCheck} disabled={busy != null || !configured}><Icons.Check size={14}/> {busy === "check" ? "Checking…" : "Check"}</button>
        </div>
      </div>

      {error && <div style={{color: "var(--err)", marginBottom: 14, fontSize: 13}}><Icons.AlertTriangle size={13}/> {error}</div>}
      {notice && <div style={{color: "var(--ok)", marginBottom: 14, fontSize: 13}}><Icons.Check size={13}/> {notice}</div>}

      {configured && (
        <div className="muted" style={{fontSize: 12.5, marginBottom: 12}}>
          <Icons.Users size={12}/> {configured.monitored_connections} client connection{configured.monitored_connections === 1 ? "" : "s"} monitoring leaks
        </div>
      )}

      <form onSubmit={e => { e.preventDefault(); save(typed, "Keys saved: used from the next inventory sync of each client."); }}>
        <div className="grid-2-eq" style={{alignItems: "start"}}>
          <div className="card">
            <div className="card-head">
              <span className="card-title">Have I Been Pwned</span>
              <Configured set={configured?.hibp}/>
            </div>
            <div className="card-body" style={{display: "flex", flexDirection: "column", gap: 12, fontSize: 13}}>
              {field(HIBP_FIELD, HIBP_HINT)}
              <div className="muted" style={{fontSize: 12}}>
                Searched by domain: each client domain must be verified in the HIBP dashboard of this key, and fit the subscription's size. Use Check to see which are.
              </div>
            </div>
          </div>
          <div className="card">
            <div className="card-head">
              <span className="card-title">h8mail providers</span>
              <Configured set={configured && Object.values(configured.h8mail).some(Boolean)}/>
            </div>
            <div className="card-body" style={{display: "flex", flexDirection: "column", gap: 14, fontSize: 13}}>
              {H8MAIL_PROVIDERS.map(([provider, keys]) => (
                <div key={provider}>
                  <div style={{fontWeight: 600, color: "var(--text-0)", marginBottom: 6}}>{provider}</div>
                  <div style={{display: "flex", flexDirection: "column", gap: 8}}>{keys.map(k => field(k))}</div>
                </div>
              ))}
              <div className="muted" style={{fontSize: 12}}>
                h8mail 2.5.6 (unmaintained since 2021): its results carry no leak date, and Leak-Lookup errors are silent. Prefer HIBP.
              </div>
            </div>
          </div>
        </div>
        <div style={{display: "flex", justifyContent: "flex-end", marginTop: 12}}>
          <button type="submit" className="btn btn-primary" disabled={busy != null || Object.keys(typed).length === 0}>
            <Icons.Lock size={14}/> {busy === "save" ? "Saving…" : "Save keys"}
          </button>
        </div>
      </form>

      {check && <CheckResult check={check}/>}
    </>
  );
}

function Configured({ set }) {
  return set
    ? <span style={{fontSize: 12, color: "var(--ok)"}}><Icons.Check size={12}/> configured</span>
    : <span className="muted" style={{fontSize: 12}}>not configured</span>;
}

function KeyField({ label, hint, set, value, onChange, onRemove, disabled }) {
  return (
    <label style={{display: "flex", flexDirection: "column", gap: 4}}>
      <span style={{display: "flex", gap: 8, alignItems: "center", fontSize: 12.5}}>
        {label}
        {set && <span style={{color: "var(--ok)", fontSize: 11.5}}><Icons.Check size={11}/> set</span>}
        {set && <button type="button" className="btn btn-ghost btn-sm" style={{marginLeft: "auto"}} onClick={onRemove} disabled={disabled}>
          <Icons.Trash size={12}/> Remove
        </button>}
      </span>
      <input className="form-input" type="password" autoComplete="new-password" value={value} onChange={e => onChange(e.target.value)}
             placeholder={set ? "•••••••• (type to replace)" : "not set"}/>
      {hint && <span className="muted" style={{fontSize: 11.5}}>{hint}</span>}
    </label>
  );
}

function CheckResult({ check }) {
  const { hibp, h8mail, domains } = check;
  const account = hibp.account;
  const unverified = domains.filter(d => d.verified === false).length;
  return (
    <div className="card" style={{marginTop: 16}}>
      <div className="card-head"><span className="card-title">Check</span></div>
      <div className="card-body" style={{fontSize: 13, display: "flex", flexDirection: "column", gap: 14}}>
        <dl className="dl" style={{gridTemplateColumns: "200px 1fr"}}>
          <dt>Have I Been Pwned</dt>
          <dd>
            {!hibp.configured ? <span className="muted">no key</span>
              : hibp.ok ? <span style={{color: "var(--ok)"}}><Icons.Check size={12}/> key accepted — {account.subscription || "subscription"}
                  {account.subscribed_until ? `, until ${new Date(account.subscribed_until).toLocaleDateString()}` : ""}</span>
              : <span style={{color: "var(--err)"}}><Icons.AlertTriangle size={12}/> {hibp.message}</span>}
          </dd>
          {hibp.ok && <>
            <dt>Infostealer logs</dt>
            <dd>{account.includes_stealer_logs == null ? "unknown" : account.includes_stealer_logs ? "included" : "not included (Pro and above)"}</dd>
            <dt>Verified domains</dt>
            <dd className="mono" style={{fontSize: 12}}>{account.verified_domains.length ? account.verified_domains.join(", ") : "none"}</dd>
          </>}
          <dt>h8mail</dt>
          <dd>
            {h8mail.installed ? "installed" : <span style={{color: h8mail.providers.length ? "var(--err)" : "var(--text-3)"}}>not installed on this server</span>}
            {` · ${h8mail.providers.length ? h8mail.providers.join(", ") : "no provider key"}`}
          </dd>
        </dl>
        <div>
          <div className="eyebrow" style={{marginBottom: 6}}>Client domains monitored{unverified ? ` — ${unverified} not verified in HIBP` : ""}</div>
          {domains.length === 0 ? <div className="muted">No client monitors leaks yet, or their directories have not been collected.</div> : (
            <table className="tbl">
              <thead><tr><th>Domain</th><th>Clients</th><th style={{width: 200}}>HIBP</th></tr></thead>
              <tbody>
                {domains.map(d => (
                  <tr key={d.domain}>
                    <td className="mono" style={{fontSize: 12.5}}>{d.domain}</td>
                    <td style={{fontSize: 12.5}}>{d.clients.join(", ")}</td>
                    <td style={{fontSize: 12.5, color: d.verified ? "var(--ok)" : d.verified === false ? "var(--err)" : "var(--text-3)"}}>
                      {d.verified == null ? "not checked" : d.verified ? "verified" : "not verified: searches refused"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
