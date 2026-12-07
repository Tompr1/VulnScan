// What the client has to handle first: its open findings as they stand
// today, by business priority then deadline, the summary per business
// service (with its report), and a dashboard card.
import React, { useCallback, useEffect, useState } from "react";
import { Icons, Prio, Sev } from "./icons.jsx";
import { businessContextApi } from "../api.js";
import {
  PRIORITY_KEYS, REPORT_FORMATS, deadlineText, filterChips, withoutFilter, workloadHeadline,
} from "./businessContextModel.js";

const PRIORITY_TITLES = { P1: "P1 · first", P2: "P2", P3: "P3", P4: "P4", none: "No priority" };

function drawerFinding(f) {
  return {
    id: f.id, title: f.title, severity: f.severity, host: f.subject || f.target, plugin: f.plugin_id,
    risk: f.risk_score, cvss: f.cvss_base, confidence: f.confidence, sla: f.sla_days, priority: f.priority ?? null,
    kev: !!f.is_kev, deviceId: f.device_id ?? null, accountId: f.directory_account_id ?? null,
    desc: f.description, remediation: f.remediation, evidence: f.evidence,
  };
}

export function WorkloadPage({ openDrawer }) {
  const [filters, setFilters] = useState({});
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");

  const load = useCallback(async () => {
    try { setData(await businessContextApi.workload(filters)); setError(""); }
    catch (e) { setError(e.message); }
  }, [filters]);
  useEffect(() => { load(); }, [load]);

  const report = async (service, fmt) => {
    setBusy(`${service}-${fmt}`); setError("");
    try { await businessContextApi.serviceReport(service, fmt); }
    catch (e) { setError(e.message); } finally { setBusy(""); }
  };

  const chips = filterChips(filters);
  return (
    <>
      <div className="ph">
        <div>
          <h1>To handle first</h1>
          <div className="sub">
            Open findings as they stand after the latest scan of each target, by business priority (severity × criticality
            of what they hit), then by deadline. A deadline runs from the first time a finding was seen.
          </div>
        </div>
      </div>
      {error && <div style={{color: "var(--err)", fontSize: 13, marginBottom: 12}}><Icons.AlertTriangle size={13}/> {error}</div>}
      {!data ? <div className="muted" style={{fontSize: 13}}>Loading…</div> : (
        <>
          <div style={{display: "grid", gridTemplateColumns: "repeat(5, 1fr)", gap: 12, marginBottom: 16}}>
            {PRIORITY_KEYS.map(key => {
              const c = data.counts[key];
              const active = filters.priority === key;
              return (
                <button key={key} className="card" onClick={() => setFilters(f => active ? withoutFilter(f, "priority") : { ...f, priority: key })}
                        style={{padding: 14, textAlign: "left", cursor: "pointer", outline: active ? "1px solid var(--accent)" : "none"}}>
                  <div style={{display: "flex", justifyContent: "space-between", alignItems: "center"}}>
                    <Prio p={key === "none" ? null : key}/>
                    <span className="muted" style={{fontSize: 11.5}}>{PRIORITY_TITLES[key]}</span>
                  </div>
                  <div style={{fontSize: 24, fontWeight: 600, color: "var(--text-0)", marginTop: 8}}>{c.open}</div>
                  <div style={{fontSize: 12, color: c.overdue ? "var(--err)" : "var(--text-3)"}}>
                    {c.overdue ? `${c.overdue} past deadline` : "none late"}
                  </div>
                </button>
              );
            })}
          </div>

          <ServicesCard services={data.services} filters={filters} setFilters={setFilters} report={report} busy={busy}/>

          <div className="card">
            <div className="card-head" style={{display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap"}}>
              <div className="card-title">Findings <span className="muted" style={{fontWeight: 400}}>{data.total}</span></div>
              {chips.map(chip => (
                <button key={chip.key} className="btn btn-sm" onClick={() => setFilters(f => withoutFilter(f, chip.key))}>
                  {chip.label} <Icons.X size={10}/>
                </button>
              ))}
              <label style={{marginLeft: "auto", fontSize: 12.5, display: "flex", gap: 6, alignItems: "center"}}>
                <input type="checkbox" checked={!!filters.overdue}
                       onChange={e => setFilters(f => e.target.checked ? { ...f, overdue: true } : withoutFilter(f, "overdue"))}/>
                Past their deadline only
              </label>
            </div>
            <div className="card-body flush">
              {!data.items.length ? <div className="empty" style={{padding: 28}}>Nothing to handle with these filters.</div> : (
                <table className="tbl">
                  <thead><tr>
                    <th style={{width: 60}}>Priority</th><th style={{width: 130}}>Deadline</th><th>Finding</th>
                    <th>Asset</th><th>Business service · owner</th>
                  </tr></thead>
                  <tbody>
                    {data.items.map(f => (
                      <tr key={f.id} onClick={() => openDrawer?.(drawerFinding(f))} style={{cursor: "pointer"}}>
                        <td><Prio p={f.priority}/></td>
                        <td style={{fontSize: 12.5, color: f.overdue ? "var(--err)" : "var(--text-1)", fontWeight: f.overdue ? 600 : 400}}>
                          {deadlineText(f)}
                        </td>
                        <td>
                          <div style={{display: "flex", gap: 8, alignItems: "center"}}>
                            <Sev s={f.severity}/>{f.is_kev && <span className="kev">KEV</span>}
                            <span style={{color: "var(--text-0)"}}>{f.title}</span>
                          </div>
                        </td>
                        <td>
                          <div className="mono" style={{fontSize: 12}}>{f.subject}</div>
                          <div className="muted" style={{fontSize: 11.5}}>criticality {f.criticality}{f.criticality_known ? "" : " (default)"}</div>
                        </td>
                        <td style={{fontSize: 12.5}}>
                          {[f.business_service, f.owner].filter(Boolean).join(" · ") || <span className="muted">—</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              {data.total > data.items.length && (
                <div className="muted" style={{padding: "10px 16px", fontSize: 12}}>
                  The first {data.items.length} of {data.total}: filter by service or priority to see the others.
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </>
  );
}

function ServicesCard({ services, filters, setFilters, report, busy }) {
  if (!services.length) return null;
  const select = (s) => setFilters(f => {
    const rest = withoutFilter(f, "service");
    return s.name == null ? { ...rest, withoutService: true } : { ...rest, service: s.name };
  });
  const isSelected = (s) => s.name == null ? !!filters.withoutService : !filters.withoutService && filters.service === s.name;
  return (
    <div className="card" style={{marginBottom: 16}}>
      <div className="card-head">
        <div className="card-title">By business service</div>
        <div style={{fontSize: 12, color: "var(--text-3)", marginTop: 2}}>
          The service of a finding is the one of what it hits (target, folder, device, CMDB). A report per service, for its owners.
        </div>
      </div>
      <div className="card-body flush">
        <table className="tbl">
          <thead><tr>
            <th>Service</th><th>Owner</th>
            {PRIORITY_KEYS.map(k => <th key={k} style={{width: 46, textAlign: "center"}}>{k === "none" ? "—" : k}</th>)}
            <th style={{width: 80}}>Late</th><th style={{width: 230}}>Report</th>
          </tr></thead>
          <tbody>
            {services.map(s => (
              <tr key={s.name ?? "(none)"} style={{cursor: "pointer", background: isSelected(s) ? "var(--surface-1)" : undefined}}
                  onClick={() => select(s)}>
                <td style={{color: s.name ? "var(--text-0)" : "var(--text-3)", fontWeight: 500}}>
                  {s.name || "Without a business service"}
                  <div className="muted" style={{fontSize: 11.5, fontWeight: 400}}>criticality up to {s.criticality}</div>
                </td>
                <td style={{fontSize: 12.5}}>{s.owners.join(", ") || <span className="muted">—</span>}</td>
                {PRIORITY_KEYS.map(k => (
                  <td key={k} style={{textAlign: "center", color: s.by_priority[k] ? "var(--text-0)" : "var(--text-3)"}}>{s.by_priority[k] || "·"}</td>
                ))}
                <td style={{color: s.overdue ? "var(--err)" : "var(--text-3)"}}>{s.overdue || "—"}</td>
                <td onClick={e => e.stopPropagation()}>
                  <div style={{display: "flex", gap: 4}}>
                    {REPORT_FORMATS.map(f => (
                      <button key={f.value} className="btn btn-sm" disabled={!!busy} onClick={() => report(s.name, f.value)}>
                        {busy === `${s.name}-${f.value}` ? "…" : f.label}
                      </button>
                    ))}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/** The dashboard's line: what is urgent, what is late. */
export function WorkloadCard({ open }) {
  const [counts, setCounts] = useState(null);
  useEffect(() => {
    businessContextApi.workload({ limit: 1 }).then(r => setCounts(r.counts)).catch(() => {});
  }, []);
  if (!counts) return null;
  const late = PRIORITY_KEYS.some(k => counts[k].overdue);
  return (
    <div className="card" style={{padding: "12px 16px", marginBottom: 16, display: "flex", alignItems: "center", gap: 14}}>
      <Icons.AlertTriangle size={15} style={{color: late || counts.P1.open ? "var(--err)" : "var(--text-3)"}}/>
      <div style={{display: "flex", gap: 6}}>
        {["P1", "P2", "P3", "P4"].map(k => (
          <span key={k} style={{display: "flex", gap: 4, alignItems: "center", fontSize: 12.5}}>
            <Prio p={k}/> {counts[k].open}
          </span>
        ))}
      </div>
      <div style={{fontSize: 13, color: "var(--text-1)"}}>{workloadHeadline(counts)}</div>
      <button className="btn btn-sm" style={{marginLeft: "auto"}} onClick={open}>To handle first <Icons.ArrowRight size={11}/></button>
    </div>
  );
}
