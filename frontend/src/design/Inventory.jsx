import React, { useState, useEffect, useCallback, useMemo } from "react";
import { Icons, Sev, Status, Empty } from "./icons.jsx";
import { inventoryApi, osqueryApi, canEdit, getUser, isAdmin } from "../api.js";
import { routeHash } from "./routes.js";
import { ContextSummary } from "./BusinessContext.jsx";
import {
  PLATFORMS, SOURCES, ageText, appsNote, compareDevices, compareIssues, cveCheckLabel, describeChange, evidencePairs,
  filterApps, filterBySeverity, filterBySource, isCveChecked, platformLabel, ruleLabel, severityRank, sourceLabel, summarizeFleet,
} from "./inventoryModel.js";
import { NodeDrawer, VersionNotice } from "./OsqueryPanel.jsx";
import { sortedUnlisted, unlistedNeedsAction, unlistedNote, unlistedTitle, versionNotice } from "./osqueryModel.js";

// Device inventory collected from Intune and from the client's osquery agents
// (one entry per machine, whoever reports it), audited after each sync:
// OS support, OS and software versions, known CVEs (CISA KEV).
// The device page is the target of the alert links (#/inventory/devices/<id>).
export function Inventory({ deviceId, openDevice, closeDevice }) {
  return deviceId != null
    ? <DeviceDetail id={deviceId} back={closeDevice} openDevice={openDevice}/>
    : <DeviceList openDevice={openDevice}/>;
}

const SYNC_STATUS = { ok: "done", error: "failed", queued: "queued" };
const label = { fontSize: 11, color: "var(--text-3)", textTransform: "uppercase", letterSpacing: "0.05em" };

export function useDebounced(value, delay = 300) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(t);
  }, [value, delay]);
  return debounced;
}

export function ErrorLine({ error }) {
  if (!error) return null;
  return <div style={{color: "var(--err)", margin: "0 0 14px", fontSize: 13}}><Icons.AlertTriangle size={13}/> {error}</div>;
}

// ── Device list ──────────────────────────────────────────────────────────

function DeviceList({ openDevice }) {
  const [devices, setDevices] = useState([]);
  const [connections, setConnections] = useState([]);
  const [unlisted, setUnlisted] = useState([]);     // enrolled in osquery, not in the inventory yet
  const [agentId, setAgentId] = useState(null);     // the one whose card is open
  const [platform, setPlatform] = useState("");
  const [severity, setSeverity] = useState("");
  const [source, setSource] = useState("");
  const [q, setQ] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [showConnections, setShowConnections] = useState(false);
  const search = useDebounced(q.trim());

  const refresh = useCallback(async () => {
    try {
      const [list, conns, waiting] = await Promise.all([
        inventoryApi.listDevices({ platform, q: search }),
        inventoryApi.listConnections(),
        osqueryApi.unlisted(),
      ]);
      setDevices(list);
      setConnections(conns);
      setUnlisted(waiting);
      setError("");
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [platform, search]);

  useEffect(() => { refresh(); }, [refresh]);
  // A queued sync, or a new device's first inventory, finishes in the
  // background: refresh until none is pending.
  const pending = unlisted.length > 0 || connections.some(c => c.last_sync_status === "queued");
  useEffect(() => {
    if (!pending) return;
    const t = setInterval(refresh, 10000);
    return () => clearInterval(t);
  }, [pending, refresh]);

  const closeAgent = useCallback(() => setAgentId(null), []);

  const shown = useMemo(() => filterBySource(filterBySeverity(devices, severity), source).slice().sort(compareDevices), [devices, severity, source]);
  const summary = summarizeFleet(devices);

  return (
    <>
      <div className="ph">
        <div>
          <h1>Devices</h1>
          <div className="sub">Devices reported by Microsoft Intune and by the osquery agents, audited after each sync: OS support, OS and software versions, known CVEs.</div>
        </div>
        <div className="actions">
          <button className="btn" onClick={refresh}><Icons.Refresh size={14}/> Refresh</button>
          {canEdit() && <button className="btn btn-primary" onClick={() => setShowConnections(true)}><Icons.Layers size={14}/> Sources</button>}
        </div>
      </div>

      <ErrorLine error={error}/>

      {connections.map(c => <ConnectionBanner key={c.id} connection={c}/>)}
      <NewVersionBanner/>
      <UnlistedBanner devices={unlisted} open={setAgentId}/>

      {!loading && connections.length === 0 ? (
        <div className="card">
          <Empty icon={Icons.Monitor} title="No device inventory yet"
                 body="Connect a Microsoft Intune tenant, or turn on osquery in Settings > osquery agents and install it on the client's computers."
                 action={canEdit() && <button className="btn btn-primary" onClick={() => setShowConnections(true)}><Icons.Plus size={14}/> Connect Intune</button>}/>
        </div>
      ) : (
        <>
          <div className="grid-stat" style={{gridTemplateColumns: "repeat(4, 1fr)", marginTop: 4}}>
            <div className="stat brand"><div className="accent-bar"/><div className="label"><Icons.Monitor size={12}/> Devices</div><div className="value">{summary.total}</div><div className="delta flat">{connections.length} source{connections.length === 1 ? "" : "s"}</div></div>
            <div className="stat neutral"><div className="accent-bar"/><div className="label"><Icons.AlertTriangle size={12}/> With issues</div><div className="value">{summary.withIssues}</div><div className="delta flat">{summary.issues} open issues</div></div>
            <div className="stat critical"><div className="accent-bar"/><div className="label">Critical</div><div className="value">{summary.critical}</div><div className="delta flat">devices</div></div>
            <div className="stat high"><div className="accent-bar"/><div className="label">High</div><div className="value">{summary.high}</div><div className="delta flat">devices</div></div>
          </div>

          <div style={{display: "flex", gap: 10, alignItems: "center", marginBottom: 12, flexWrap: "wrap"}}>
            <div className="field" style={{maxWidth: 300, flex: 1}}>
              <Icons.Search size={14} className="icon"/>
              <input placeholder="Search name, user, serial…" value={q} onChange={e => setQ(e.target.value)}/>
            </div>
            <select className="form-input" style={{width: 170}} value={platform} onChange={e => setPlatform(e.target.value)}>
              <option value="">All platforms</option>
              {PLATFORMS.map(p => <option key={p.id} value={p.id}>{p.label}</option>)}
            </select>
            <select className="form-input" style={{width: 190}} value={severity} onChange={e => setSeverity(e.target.value)}>
              <option value="">All devices</option>
              <option value="critical">Critical issues</option>
              <option value="high">High or worse</option>
              <option value="medium">Medium or worse</option>
              <option value="none">No issue</option>
            </select>
            <select className="form-input" style={{width: 150}} value={source} onChange={e => setSource(e.target.value)} aria-label="Source">
              <option value="">All sources</option>
              {SOURCES.map(s => <option key={s.id} value={s.id}>{s.label}</option>)}
            </select>
            <span style={{marginLeft: "auto", fontSize: 12, color: "var(--text-3)"}}>{shown.length} of {devices.length}</span>
          </div>

          <div className="card">
            <div className="card-body flush">
              {loading && devices.length === 0 ? (
                <div style={{padding: 40, textAlign: "center", color: "var(--text-3)"}}>Loading devices…</div>
              ) : shown.length === 0 ? (
                devices.length === 0 && !platform && !search
                  ? <Empty icon={Icons.Monitor} title="No device yet" body="Devices appear here after the first sync of a source."/>
                  : <Empty icon={Icons.Search} title="No device matches" body="Change the search or the filters."/>
              ) : (
                <table className="tbl">
                  <thead><tr>
                    <th>Device</th><th>User</th><th>OS</th><th style={{width: 170}}>Issues</th>
                    <th style={{width: 140}}>Source</th><th style={{width: 110}}>Compliance</th><th style={{width: 120}}>Last check-in</th>
                  </tr></thead>
                  <tbody>
                    {shown.map(d => (
                      <tr key={d.id} className="clickable" onClick={() => openDevice(d.id)}>
                        <td>
                          <div style={{color: "var(--text-0)", fontWeight: 500}}>{d.name}</div>
                          <div className="muted mono" style={{fontSize: 11}}>{d.model || d.serial_number || ""}</div>
                        </td>
                        <td style={{fontSize: 12.5, color: "var(--text-2)"}}>{d.user_principal_name || "—"}</td>
                        <td style={{fontSize: 12.5}}>
                          <div>{platformLabel(d.platform)}</div>
                          <div className="muted mono" style={{fontSize: 11}}>{d.os_version || ""}</div>
                        </td>
                        <td>
                          {d.issue_count > 0
                            ? <span style={{display: "inline-flex", gap: 8, alignItems: "center"}}><Sev s={d.highest_severity}/><span className="mono" style={{fontSize: 12}}>{d.issue_count}</span></span>
                            : <span style={{color: "var(--ok)", fontSize: 12}}><Icons.Check size={12}/> None</span>}
                        </td>
                        <td><SourceTags sources={d.sources}/></td>
                        <td style={{fontSize: 12, color: d.compliance_state === "noncompliant" ? "var(--err)" : "var(--text-2)"}}>{d.compliance_state || "—"}</td>
                        <td className="muted" style={{fontSize: 12}}>{ageText(d.last_check_in_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </>
      )}

      {agentId != null && <NodeDrawer id={agentId} close={closeAgent}/>}
      {showConnections && <ConnectionsModal close={() => { setShowConnections(false); refresh(); }}/>}
    </>
  );
}

function SourceTags({ sources }) {
  return <span style={{display: "inline-flex", gap: 4}}>{(sources || []).map(s => <span key={s} className="tag">{sourceLabel(s)}</span>)}</span>;
}

function ConnectionBanner({ connection: c }) {
  if (c.last_sync_status !== "error" && c.last_sync_status !== "queued") return null;
  const failed = c.last_sync_status === "error";
  return (
    <div style={{
      display: "flex", gap: 10, alignItems: "flex-start", padding: "10px 14px", marginBottom: 12, borderRadius: 8, fontSize: 13,
      border: `1px solid ${failed ? "var(--err)" : "var(--line)"}`, background: "var(--surface-1)",
    }}>
      {failed ? <Icons.AlertTriangle size={14} color="var(--err)"/> : <Icons.Refresh size={14} className="spin"/>}
      <div>
        <strong>{c.name}</strong>{" — "}
        {failed ? <>last sync failed: {c.last_sync_message}</> : <>sync in progress; the list refreshes when it completes.</>}
      </div>
    </div>
  );
}

// A device enrolls at once, but joins the list with its software: without this
// line it looks lost in between.
const UNLISTED_SHOWN = 5;

// A newer osquery exists, whatever version the client chose. Hidden in this
// browser once read; Settings > osquery agents goes on showing it.
const HIDDEN_VERSION = "vs-osquery-version-read";

function NewVersionBanner() {
  const [notice, setNotice] = useState(null);
  const clientId = getUser()?.workspace_id;
  useEffect(() => {
    let live = true;
    osqueryApi.settings().then(s => { if (live) setNotice(versionNotice(s)); }).catch(() => {});  // the list matters more
    return () => { live = false; };
  }, []);
  const read = notice && `${clientId}:${notice.kind}:${notice.version}`;
  if (!notice || localStorage.getItem(HIDDEN_VERSION) === read) return null;
  return (
    <div style={{marginBottom: 12}}>
      <VersionNotice notice={notice}>
        <a className="btn btn-sm" href={routeHash({ clientId, page: "settings" })}>Open Settings</a>
        <button className="btn btn-ghost btn-icon btn-sm" title="Hide" aria-label="Hide"
                onClick={() => { localStorage.setItem(HIDDEN_VERSION, read); setNotice(null); }}><Icons.X size={13}/></button>
      </VersionNotice>
    </div>
  );
}

function UnlistedBanner({ devices, open }) {
  if (!devices.length) return null;
  const shown = sortedUnlisted(devices).slice(0, UNLISTED_SHOWN);
  return (
    <div role="status" style={{
      display: "flex", gap: 10, alignItems: "flex-start", padding: "10px 14px", marginBottom: 12, borderRadius: 8, fontSize: 13,
      border: "1px solid var(--line)", background: "var(--surface-1)",
    }}>
      <span style={{marginTop: 2, color: "var(--brand-text)"}}><Icons.Clock size={14}/></span>
      <div style={{display: "flex", flexDirection: "column", gap: 4, minWidth: 0}}>
        <strong>{unlistedTitle(devices)}</strong>
        {shown.map(d => (
          <div key={d.node_id} style={{color: unlistedNeedsAction(d) ? "var(--sev-high)" : "var(--text-2)", fontSize: 12.5}}>
            <button className="btn btn-ghost btn-sm" style={{padding: "0 6px", marginLeft: -6, height: 22, color: "var(--brand-text)"}} onClick={() => open(d.node_id)}>{d.name}</button>
            {" "}{unlistedNote(d)}
          </div>
        ))}
        {devices.length > shown.length && <div className="muted" style={{fontSize: 12.5}}>and {devices.length - shown.length} more, in Settings &gt; osquery agents</div>}
      </div>
    </div>
  );
}

// ── Device page ──────────────────────────────────────────────────────────

function DeviceDetail({ id, back, openDevice }) {
  const [device, setDevice] = useState(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState("issues");

  useEffect(() => {
    let cancelled = false;
    setDevice(null);
    inventoryApi.getDevice(id)
      .then(d => { if (!cancelled) { setDevice(d); setError(""); } })
      .catch(e => { if (!cancelled) setError(e.message); });
    return () => { cancelled = true; };
  }, [id]);

  if (error) {
    return (
      <>
        <button className="btn btn-ghost btn-sm" onClick={back}><Icons.ChevronLeft size={14}/> Devices</button>
        <div className="card" style={{marginTop: 14}}><Empty icon={Icons.AlertTriangle} title="Device unavailable" body={error}/></div>
      </>
    );
  }
  if (!device) return <div style={{padding: 60, textAlign: "center", color: "var(--text-3)"}}>Loading device…</div>;

  const issues = device.issues.slice().sort(compareIssues);
  const worst = issues.reduce((w, i) => (w == null || severityRank(i.severity) < severityRank(w) ? i.severity : w), null);
  const exploited = issues.filter(i => i.is_kev).length;
  const tabs = [
    ["issues", `Issues (${issues.length})`],
    ["apps", `Applications (${device.apps.length})`],
    ["details", "Details"],
    ["history", `History (${device.changes.length})`],
  ];

  return (
    <>
      <button className="btn btn-ghost btn-sm" onClick={back} style={{marginBottom: 10}}><Icons.ChevronLeft size={14}/> Devices</button>
      <div className="ph">
        <div>
          <h1 style={{display: "flex", alignItems: "center", gap: 10}}>
            {device.name}
            {worst && <Sev s={worst}/>}
            {exploited > 0 && <span className="kev">KEV × {exploited}</span>}
            <SourceTags sources={device.sources}/>
            {device.removed_at && <span className="tag">removed</span>}
          </h1>
          <div className="sub">
            {platformLabel(device.platform)} {device.os_version || ""}
            {device.user_principal_name ? ` · ${device.user_principal_name}` : ""}
            {` · last check-in ${ageText(device.last_check_in_at)}`}
          </div>
        </div>
        <div className="actions"><ContextSummary kind="device" id={device.id} title={device.name}/></div>
      </div>

      {device.merged_into_id != null && (
        <div style={{padding: "10px 14px", marginBottom: 12, borderRadius: 8, border: "1px solid var(--line)", background: "var(--surface-1)", fontSize: 13}}>
          <Icons.Info size={13}/> Another source reports this same machine (same serial number) and is shown instead: this page keeps what {sourceLabel(device.sources[0])} said of it.{" "}
          <button className="btn btn-sm" onClick={() => openDevice(device.merged_into_id)}>Open the current page</button>
        </div>
      )}
      <AuditInfo audit={device.last_audit}/>

      <div style={{display: "flex", gap: 0, margin: "8px 0 16px", borderBottom: "1px solid var(--line)"}}>
        {tabs.map(([k, l]) => (
          <button key={k} onClick={() => setTab(k)} style={{
            padding: "10px 14px", fontSize: 13, fontWeight: 500,
            color: tab === k ? "var(--text-0)" : "var(--text-3)",
            borderBottom: tab === k ? "2px solid var(--brand)" : "2px solid transparent", marginBottom: -1,
          }}>{l}</button>
        ))}
      </div>

      {tab === "issues" && <IssueList issues={issues} audited={!!device.last_audit}/>}
      {tab === "apps" && <AppList apps={device.apps} note={appsNote(device)}/>}
      {tab === "details" && <DeviceProperties device={device} openDevice={openDevice}/>}
      {tab === "history" && <ChangeList changes={device.changes}/>}
    </>
  );
}

function AuditInfo({ audit }) {
  if (!audit) {
    return <div style={{fontSize: 13, color: "var(--text-3)", marginBottom: 8}}><Icons.Info size={13}/> Not audited yet: issues appear after the next sync.</div>;
  }
  return (
    <div style={{marginBottom: 8}}>
      <div style={{fontSize: 12.5, color: "var(--text-3)"}}>
        <Icons.Clock size={12}/> Audited {audit.audited_at ? new Date(audit.audited_at).toLocaleString() : "—"} · job #{audit.job_id} · {audit.issues} issues on {audit.devices} devices
      </div>
      {audit.warnings.length > 0 && (
        <div style={{marginTop: 8, padding: "10px 14px", borderRadius: 8, border: "1px solid var(--sev-medium)", fontSize: 13, color: "var(--text-1)"}}>
          <div style={{fontWeight: 600, marginBottom: 4}}><Icons.AlertTriangle size={13} color="var(--sev-medium)"/> Incomplete audit: a device without issues is not necessarily up to date</div>
          {audit.warnings.map(w => <div key={w}>• {w}</div>)}
        </div>
      )}
    </div>
  );
}

// Shared with the account page (Identities.jsx): its own rule labels and empty texts.
export function IssueList({ issues, audited, label: labelOf = ruleLabel,
                            empty = ["No issue on this device", "Supported OS, up-to-date versions and no known CVE at the last audit."],
                            notAudited = "Run a sync to audit this device." }) {
  const [open, setOpen] = useState(null);
  if (issues.length === 0) {
    return (
      <div className="card">
        <Empty icon={audited ? Icons.Check : Icons.Clock}
               title={audited ? empty[0] : "No audit yet"}
               body={audited ? empty[1] : notAudited}/>
      </div>
    );
  }
  return (
    <div style={{display: "flex", flexDirection: "column", gap: 8}}>
      {issues.map(issue => {
        const expanded = open === issue.id;
        const headline = issue.title.replace(/ — [^—]+$/, "");
        return (
          <div key={issue.id} className="card">
            <div onClick={() => setOpen(expanded ? null : issue.id)}
                 style={{display: "flex", gap: 10, alignItems: "center", padding: "12px 16px", cursor: "pointer"}}>
              <Sev s={issue.severity}/>
              {issue.is_kev && <span className="kev">KEV</span>}
              <span style={{flex: 1, color: "var(--text-0)", fontWeight: 500, fontSize: 13.5}}>{headline}</span>
              <span className="tag">{labelOf(issue.rule)}</span>
              {expanded ? <Icons.ChevronDown size={14}/> : <Icons.ChevronRight size={14}/>}
            </div>
            {expanded && <IssueBody issue={issue}/>}
          </div>
        );
      })}
    </div>
  );
}

function IssueBody({ issue }) {
  const pairs = evidencePairs(issue.evidence);
  return (
    <div style={{padding: "0 16px 16px", borderTop: "1px solid var(--line)"}}>
      <div style={{whiteSpace: "pre-wrap", fontSize: 13.5, lineHeight: 1.65, color: "var(--text-1)", marginTop: 14}}>{issue.description}</div>
      <div style={{marginTop: 14, padding: "12px 14px", borderRadius: 8, borderLeft: "3px solid var(--ok)", background: "rgba(95,184,122,0.06)"}}>
        <div style={{...label, color: "var(--ok)", fontWeight: 600, marginBottom: 6}}><Icons.Shield size={12}/> Recommended action</div>
        <div style={{whiteSpace: "pre-wrap", fontSize: 13.5, lineHeight: 1.6, color: "var(--text-1)"}}>{issue.remediation}</div>
      </div>
      {pairs.length > 0 && (
        <dl className="dl" style={{marginTop: 14}}>
          {pairs.map(([k, v]) => <React.Fragment key={k}><dt>{k}</dt><dd className="mono" style={{fontSize: 12}}>{v}</dd></React.Fragment>)}
        </dl>
      )}
      {issue.references.length > 0 && (
        <div style={{marginTop: 14, display: "flex", flexDirection: "column", gap: 4}}>
          <div className="eyebrow">References</div>
          {issue.references.map(r => (
            <a key={r} href={r} target="_blank" rel="noopener noreferrer" style={{fontSize: 12.5, color: "var(--brand-text)"}}>
              <Icons.External size={11}/> {r}
            </a>
          ))}
        </div>
      )}
      <div style={{marginTop: 12, fontSize: 11.5, color: "var(--text-3)"}}>
        Status {issue.status}{issue.priority ? ` · priority ${issue.priority}` : ""}{issue.sla_days != null ? ` · SLA ${issue.sla_days} days` : ""} · finding #{issue.id} (job #{issue.job_id})
      </div>
    </div>
  );
}

function AppList({ apps, note }) {
  const [q, setQ] = useState("");
  const [check, setCheck] = useState("");
  const shown = filterApps(apps, q, check);
  const checked = apps.filter(isCveChecked).length;
  return (
    <div className="card">
      <div className="card-head">
        <div className="field" style={{maxWidth: 300}}>
          <Icons.Search size={14} className="icon"/>
          <input placeholder="Search applications…" value={q} onChange={e => setQ(e.target.value)}/>
        </div>
        <select className="form-input" style={{width: 190}} value={check} onChange={e => setCheck(e.target.value)} aria-label="CVE check">
          <option value="">All applications</option>
          <option value="checked">Checked for CVEs</option>
          <option value="unchecked">Not checked</option>
        </select>
        <span style={{marginLeft: "auto", fontSize: 12, color: "var(--text-3)"}}>{shown.length} of {apps.length}</span>
      </div>
      {checked < apps.length && (
        <div style={{padding: "10px 16px", fontSize: 12.5, color: "var(--text-2)"}}>
          <Icons.AlertTriangle size={12}/> {apps.length - checked} of {apps.length} applications are not checked against known CVEs: no issue on them does not mean they are safe.
        </div>
      )}
      {apps.length > 0 && note && <div style={{padding: "10px 16px", fontSize: 12.5, color: "var(--text-2)"}}><Icons.Info size={12}/> {note}</div>}
      <div className="card-body flush">
        {apps.length === 0 ? (
          <Empty icon={Icons.Layers} title="No application reported" body={note}/>
        ) : (
          <table className="tbl">
            <thead><tr><th>Application</th><th style={{width: 200}}>Version</th><th>Publisher</th><th style={{width: 180}}>Known CVEs</th></tr></thead>
            <tbody>
              {shown.map((a, n) => (
                <tr key={`${a.name}-${a.version}-${n}`}>
                  <td style={{color: "var(--text-0)"}}>{a.name}</td>
                  <td className="mono" style={{fontSize: 12}}>{a.version || "—"}</td>
                  <td className="muted" style={{fontSize: 12}}>{a.publisher || "—"}</td>
                  <td style={{fontSize: 12, color: isCveChecked(a) ? "var(--text-2)" : "var(--sev-medium)"}}>{cveCheckLabel(a.cve_check)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function DeviceProperties({ device: d, openDevice }) {
  const yesNo = v => (v == null ? "—" : v ? "Yes" : "No");
  const rows = [
    ["Platform", platformLabel(d.platform)],
    ["Operating system", `${d.os_name || ""} ${d.os_version || ""}`.trim() || "—"],
    ["Model", [d.manufacturer, d.model].filter(Boolean).join(" ") || "—"],
    ["Serial number", d.serial_number || "—"],
    ["User", d.user_principal_name || "—"],
    ["Ownership", d.ownership || "—"],
    ["Compliance", d.compliance_state || "—"],
    ["Encrypted", yesNo(d.is_encrypted)],
    ...(d.kernel_version ? [["Running kernel", d.kernel_version]] : []),
    ["Security patch level", d.security_patch_level || "—"],
    ["Last check-in", d.last_check_in_at ? new Date(d.last_check_in_at).toLocaleString() : "—"],
    ["First seen", d.first_seen_at ? new Date(d.first_seen_at).toLocaleString() : "—"],
    [`Id in ${sourceLabel((d.sources || [])[0])}`, d.external_id],
    ...(d.other_records || []).map(r => [`Also in ${sourceLabel(r.source)}`,
      <button key={r.id} className="btn btn-sm" onClick={() => openDevice(r.id)}>{r.name} · last check-in {ageText(r.last_check_in_at)}</button>]),
  ];
  return (
    <div className="card"><div className="card-body">
      <dl className="dl">
        {rows.map(([k, v]) => <React.Fragment key={k}><dt>{k}</dt><dd>{v}</dd></React.Fragment>)}
      </dl>
    </div></div>
  );
}

export function ChangeList({ changes, describe = describeChange }) {
  if (changes.length === 0) {
    return <div className="card"><Empty icon={Icons.Clock} title="No change recorded" body="Changes appear from the second sync on."/></div>;
  }
  return (
    <div className="card"><div className="card-body flush">
      <table className="tbl">
        <thead><tr><th style={{width: 180}}>Detected</th><th>Change</th></tr></thead>
        <tbody>
          {changes.map((c, n) => (
            <tr key={`${c.detected_at}-${n}`}>
              <td className="muted mono" style={{fontSize: 12}}>{new Date(c.detected_at).toLocaleString()}</td>
              <td style={{fontSize: 13}}>{describe(c)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div></div>
  );
}

// ── Sources: Intune connections, osquery agents ─────────────────────────

const EMPTY_CONNECTION = { name: "", tenant_id: "", client_id: "", client_secret: "", sync_frequency: "daily", collect_identities: false, check_leaks: false };
// Outcome of the directory accounts collection (Entra ID users) and of the
// data leak check of their mail domains.
const IDENTITY_STATUS = {
  ok: { text: "collected", color: "var(--ok)" },
  partial: { text: "partly collected", color: "var(--warn)" },
  error: { text: "failed", color: "var(--err)" },
};
const LEAK_STATUS = {
  ok: { text: "checked", color: "var(--ok)" },
  partial: { text: "partly checked", color: "var(--warn)" },
  error: { text: "failed", color: "var(--err)" },
};

function ConnectionOption({ label, hint, checked, status, at, message, editable, disabled, onChange }) {
  return (
    <div style={{marginTop: 4, fontSize: 11, color: "var(--text-3)"}} title={message || hint}>
      <label style={{display: "flex", alignItems: "center", gap: 6}}>
        <input type="checkbox" checked={!!checked} disabled={!editable || disabled} onChange={e => onChange(e.target.checked)}/>
        {label}
      </label>
      {checked && status && <div style={{color: status.color, paddingLeft: 19}}>{status.text}{at ? ` ${ageText(at)}` : ""}</div>}
    </div>
  );
}

function IdentityToggle({ connection: c, editable, disabled, onChange }) {
  return <ConnectionOption label="Directory accounts" hint="Users, MFA methods, admin roles and last sign-ins of the Entra ID tenant, and the leaked credentials Entra ID Protection detected (Entra ID P2)"
                           checked={c.collect_identities} status={IDENTITY_STATUS[c.identity_sync_status]} at={c.identity_sync_at}
                           message={c.identity_sync_message} editable={editable} disabled={disabled} onChange={onChange}/>;
}

function LeakToggle({ connection: c, editable, disabled, onChange }) {
  return <ConnectionOption label="Data leaks" hint="Search the mail domains of the directory in data leaks and infostealer logs (providers set in Root)"
                           checked={c.check_leaks} status={LEAK_STATUS[c.leak_check_status]} at={c.leak_check_at}
                           message={c.leak_check_message} editable={editable && c.collect_identities} disabled={disabled} onChange={onChange}/>;
}

// Leaked credentials detected by Entra ID Protection: read with the directory
// when the tenant has Entra ID P2, nothing to switch on.
const PROTECTION_STATUS = {
  ok: { text: "Entra ID P2: leaked credentials checked", color: "var(--ok)" },
  no_p2: { text: "No Entra ID P2: Microsoft's leaked credentials not available", color: "var(--text-3)" },
  error: { text: "Entra ID Protection check failed", color: "var(--err)" },
};

function ProtectionStatus({ connection: c }) {
  const status = c.collect_identities && PROTECTION_STATUS[c.protection_check_status];
  if (!status) return null;
  return (
    <div style={{marginTop: 4, paddingLeft: 19, fontSize: 11, color: status.color}} title={c.protection_check_message || ""}>
      {status.text}{c.protection_check_at && c.protection_check_status !== "error" ? ` ${ageText(c.protection_check_at)}` : ""}
    </div>
  );
}

function DirectoryChecks({ checks }) {
  return (
    <div style={{fontSize: 12, border: "1px solid var(--line)", borderRadius: 6, padding: "10px 12px", display: "flex", flexDirection: "column", gap: 4}}>
      <div style={{fontWeight: 600, color: "var(--text-0)", marginBottom: 2}}>Entra ID directory — {checks.name}</div>
      {checks.list.map(c => (
        <div key={c.name} style={{display: "flex", gap: 6, alignItems: "baseline", color: c.ok ? "var(--text-2)" : c.required ? "var(--err)" : "var(--warn)"}}>
          {c.ok ? <Icons.Check size={11}/> : <Icons.AlertTriangle size={11}/>}
          <span>{c.detail}{!c.ok && !c.required ? " — optional, left unknown" : ""}</span>
        </div>
      ))}
    </div>
  );
}

function ConnectionsModal({ close }) {
  const [connections, setConnections] = useState([]);
  const [form, setForm] = useState(EMPTY_CONNECTION);
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [checks, setChecks] = useState(null);
  const admin = isAdmin();

  const refresh = useCallback(async () => {
    try { setConnections(await inventoryApi.listConnections()); }
    catch (e) { setError(e.message); }
  }, []);
  useEffect(() => { refresh(); }, [refresh]);

  const run = async (key, action, success) => {
    setBusy(key); setError(""); setNotice("");
    try {
      const result = await action();
      setNotice(typeof success === "function" ? success(result) : success);
      await refresh();
      return true;
    } catch (e) {
      setError(e.message);
      return false;
    } finally {
      setBusy(null);
    }
  };

  const create = async (e) => {
    e.preventDefault();
    if (await run("create", () => inventoryApi.createConnection(form), "Connection saved. Use Test, then Sync now.")) setForm(EMPTY_CONNECTION);
  };
  const update = (k, v) => setForm(f => ({ ...f, [k]: v }));
  const test = (c) => run(`test-${c.id}`, () => inventoryApi.testConnection(c.id), r => {
    setChecks(r.directory_checks ? { name: c.name, list: r.directory_checks } : null);
    if (r.ok === false) { setError(r.message); return ""; }
    return r.message;
  });
  const toggleIdentities = (c, on) => run(`ident-${c.id}`, () => inventoryApi.updateConnection(c.id, { collect_identities: on }),
    on ? "Directory accounts will be collected at the next sync. Use Test to check the permissions." : "Directory accounts are no longer collected.");
  const toggleLeaks = (c, on) => run(`leaks-${c.id}`, () => inventoryApi.updateConnection(c.id, { check_leaks: on }),
    on ? "The mail domains of the directory will be checked for data leaks at the next sync." : "Data leaks are no longer checked.");

  return (
    <>
      <div className="drawer-backdrop" onClick={close}/>
      <div className="modal" style={{maxWidth: 720}}>
        <div className="drawer-head">
          <Icons.Layers size={16} color="var(--brand)"/>
          <span style={{fontSize: 14, fontWeight: 600, color: "var(--text-0)"}}>Inventory sources</span>
          <button className="btn btn-ghost btn-icon btn-sm" onClick={close} style={{marginLeft: "auto"}}><Icons.X size={14}/></button>
        </div>
        <div style={{padding: "16px 24px 24px", display: "flex", flexDirection: "column", gap: 16, maxHeight: "75vh", overflowY: "auto"}}>
          {error && <div style={{color: "var(--err)", fontSize: 12.5}}><Icons.AlertTriangle size={12}/> {error}</div>}
          {notice && <div style={{color: "var(--ok)", fontSize: 12.5}}><Icons.Check size={12}/> {notice}</div>}

          {connections.length > 0 && (
            <table className="tbl">
              <thead><tr><th>Source</th><th style={{width: 130}}>Sync</th><th style={{width: 150}}>Last sync</th><th style={{width: 210}}/></tr></thead>
              <tbody>
                {connections.map(c => (
                  <tr key={c.id}>
                    <td>
                      <div style={{color: "var(--text-0)", fontWeight: 500}}>{c.name}</div>
                      {c.provider === "osquery" ? (
                        <div className="muted" style={{fontSize: 11}}>PCs, Macs and Linux machines; managed in Settings &gt; osquery agents. A new device joins within the hour.</div>
                      ) : (
                        <>
                          <div className="muted mono" style={{fontSize: 11}}>Intune tenant {c.tenant_id}</div>
                          <IdentityToggle connection={c} editable={admin} disabled={busy != null} onChange={on => toggleIdentities(c, on)}/>
                          <ProtectionStatus connection={c}/>
                          <LeakToggle connection={c} editable={admin} disabled={busy != null} onChange={on => toggleLeaks(c, on)}/>
                        </>
                      )}
                    </td>
                    <td>
                      {admin ? (
                        <select className="form-input" value={c.sync_frequency} disabled={busy != null}
                                onChange={e => run(`freq-${c.id}`, () => inventoryApi.updateConnection(c.id, { sync_frequency: e.target.value }), "Frequency saved.")}>
                          <option value="daily">Daily</option><option value="weekly">Weekly</option><option value="manual">Manual</option>
                        </select>
                      ) : <span style={{fontSize: 12.5}}>{c.sync_frequency}</span>}
                    </td>
                    <td>
                      {c.last_sync_status ? <Status s={SYNC_STATUS[c.last_sync_status] || c.last_sync_status}/> : <span className="muted">never</span>}
                      <div className="muted" style={{fontSize: 11, marginTop: 2}} title={c.last_sync_message || ""}>{c.last_sync_at ? ageText(c.last_sync_at) : ""}</div>
                    </td>
                    <td style={{textAlign: "right", whiteSpace: "nowrap"}}>
                      {admin && c.provider !== "osquery" && <button className="btn btn-sm" disabled={busy != null}
                                        onClick={() => test(c)}>
                        {busy === `test-${c.id}` ? <Icons.Refresh size={12} className="spin"/> : <Icons.Check size={12}/>} Test
                      </button>}{" "}
                      {canEdit() && <button className="btn btn-sm" disabled={busy != null}
                                            onClick={() => run(`sync-${c.id}`, () => inventoryApi.syncConnection(c.id), r => `Sync queued (job #${r.job_id}).`)}>
                        <Icons.Refresh size={12}/> Sync now
                      </button>}{" "}
                      {admin && c.provider !== "osquery" && <button className="btn btn-sm btn-ghost" disabled={busy != null} title="Delete"
                                        onClick={() => window.confirm(`Delete "${c.name}", its device inventory and its directory accounts? Past findings are kept.`) &&
                                          run(`delete-${c.id}`, () => inventoryApi.deleteConnection(c.id), r => `Connection deleted (${r.deleted_devices} devices, ${r.deleted_accounts} accounts).`)}>
                        <Icons.Trash size={12}/>
                      </button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {checks && <DirectoryChecks checks={checks}/>}

          {admin ? (
            <form onSubmit={create} style={{display: "flex", flexDirection: "column", gap: 12, borderTop: connections.length ? "1px solid var(--line)" : "none", paddingTop: connections.length ? 16 : 0}}>
              <div className="eyebrow" style={{margin: 0}}>New Microsoft Intune connection</div>
              <div style={{fontSize: 12.5, color: "var(--text-3)", lineHeight: 1.6}}>
                Register an application in Microsoft Entra ID, grant it the <strong>application</strong> permission
                <span className="mono"> DeviceManagementManagedDevices.Read.All</span> with admin consent (read-only),
                then create a client secret. The secret is stored encrypted and never shown again.
              </div>
              <div style={{display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12}}>
                <div><label className="form-label">Name</label><input className="form-input" value={form.name} onChange={e => update("name", e.target.value)} placeholder="Tenant de test" required/></div>
                <div><label className="form-label">Sync</label>
                  <select className="form-input" value={form.sync_frequency} onChange={e => update("sync_frequency", e.target.value)}>
                    <option value="daily">Daily</option><option value="weekly">Weekly</option><option value="manual">Manual</option>
                  </select>
                </div>
                <div><label className="form-label">Tenant ID</label><input className="form-input mono" value={form.tenant_id} onChange={e => update("tenant_id", e.target.value.trim())} placeholder="00000000-0000-0000-0000-000000000000" required/></div>
                <div><label className="form-label">Client ID</label><input className="form-input mono" value={form.client_id} onChange={e => update("client_id", e.target.value.trim())} placeholder="00000000-0000-0000-0000-000000000000" required/></div>
              </div>
              <div><label className="form-label">Client secret</label><input className="form-input" type="password" autoComplete="new-password" value={form.client_secret} onChange={e => update("client_secret", e.target.value)} required minLength={8}/></div>
              <label style={{display: "flex", gap: 8, alignItems: "flex-start", fontSize: 12.5, color: "var(--text-2)", lineHeight: 1.6}}>
                <input type="checkbox" checked={form.collect_identities} onChange={e => update("collect_identities", e.target.checked)} style={{marginTop: 4}}/>
                <span>
                  Also collect the <strong>directory accounts</strong> of this tenant (users, MFA methods, admin roles, last sign-ins).
                  Add the application permissions <span className="mono">User.Read.All</span> (required),
                  <span className="mono"> AuditLog.Read.All</span>, <span className="mono">UserAuthenticationMethod.Read.All</span> and
                  <span className="mono"> Directory.Read.All</span>. Last sign-ins and the MFA report need Microsoft Entra ID P1.
                </span>
              </label>
              <label style={{display: "flex", gap: 8, alignItems: "flex-start", fontSize: 12.5, color: form.collect_identities ? "var(--text-2)" : "var(--text-3)", lineHeight: 1.6}}>
                <input type="checkbox" checked={form.check_leaks && form.collect_identities} disabled={!form.collect_identities}
                       onChange={e => update("check_leaks", e.target.checked)} style={{marginTop: 4}}/>
                <span>
                  Also check the <strong>mail domains</strong> of these accounts for <strong>data leaks</strong> and infostealer logs,
                  with the providers set in Root (XposedOrNot, h8mail). The domains are sent to the h8mail providers;
                  with XposedOrNot, each domain must be verified in the XposedOrNot dashboard.
                </span>
              </label>
              <div style={{display: "flex", justifyContent: "flex-end"}}>
                <button type="submit" className="btn btn-primary" disabled={busy != null}>
                  {busy === "create" ? <><Icons.Refresh size={12} className="spin"/> Saving…</> : <><Icons.Plus size={12}/> Add connection</>}
                </button>
              </div>
            </form>
          ) : connections.length === 0 && (
            <div style={{fontSize: 13, color: "var(--text-3)"}}>An administrator can connect an Intune tenant.</div>
          )}
        </div>
      </div>
    </>
  );
}
