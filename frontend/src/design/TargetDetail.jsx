// The page of one machine (a scan target): its dashboard — current findings,
// trend across scans, what changed since the previous scan, exposed services
// — and the history of every scan of it, each with its findings counted.
// Data: GET /assets/targets/overview (routes_assets.target_overview).
import React, { useState, useEffect, useCallback, useMemo, useRef } from "react";
import { Icons, Sev, Prio, Pip, Risk, Status, Donut } from "./icons.jsx";
import { assetsApi, canEdit } from "../api.js";
import { NewScanModal } from "./Assets.jsx";
import { adaptFinding } from "./JobDetail.jsx";
import { ContextChips, ContextSummary } from "./BusinessContext.jsx";
import { NetworkDeviceCard, NetworkDeviceModal, useNetworkDevice } from "./NetworkDevice.jsx";
import { age, formatDuration, scanTrend, severityParts } from "./assetsModel.js";

const SEV_COLOR = {
  critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)",
  low: "var(--sev-low)", info: "var(--sev-info)",
};
const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
// The trend stacks the findings that carry a risk; info (port lists,
// banners) shows in the tooltip only, or it would hide them.
const TREND_SEVERITIES = ["critical", "high", "medium", "low"];

const when = (iso) => iso
  ? new Date(iso).toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })
  : "—";

export function TargetDetail({ assetId, target, back, openJob, openDrawer, onLoaded }) {
  const [data, setData] = useState(null);
  const [folder, setFolder] = useState(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState("scans");
  const [scanning, setScanning] = useState(false);
  const [sev, setSev] = useState("");
  const [settingUp, setSettingUp] = useState(false);
  const network = useNetworkDevice(assetId, target);

  const refresh = useCallback(async () => {
    // The folder names the way back, even when the machine cannot be shown.
    assetsApi.get(assetId).then(setFolder).catch(() => setFolder(null));
    try {
      setData(await assetsApi.targetOverview(target, assetId));
      setError("");
    } catch (e) { setError(e.message); }
  }, [target, assetId]);

  useEffect(() => { setData(null); refresh(); }, [refresh]);
  useEffect(() => { if (data) onLoaded?.(data.target, data.name || data.target, folder); }, [data, folder, onLoaded]);

  // A device just read has a new scan: the checks of its version.
  const readAt = network.device?.identity?.read_at;
  const lastRead = useRef(undefined);
  useEffect(() => {
    if (!network.loaded) { lastRead.current = undefined; return; }
    if (lastRead.current !== undefined && readAt && readAt !== lastRead.current) refresh();
    lastRead.current = readAt ?? null;
  }, [network.loaded, readAt, refresh]);

  // Follow a scan in progress.
  const active = data?.summary?.active > 0;
  const reloadDevice = network.reload;
  useEffect(() => { if (!active) reloadDevice(); }, [active, reloadDevice]);
  useEffect(() => {
    if (!active) return;
    const t = setInterval(refresh, 4000);
    return () => clearInterval(t);
  }, [active, refresh]);

  const trend = useMemo(() => scanTrend(data?.jobs, 15), [data]);
  const findings = useMemo(() => (data?.findings || []).map(f => ({
    ...adaptFinding(f, data.target), firstSeen: f.first_seen_at, seenIn: f.seen_in, isNew: f.is_new,
  })), [data]);

  if (error && !data) {
    return (
      <>
        <BackBar back={back} folder={folder}/>
        <div className="card" style={{padding: 40, textAlign: "center", color: "var(--err)", fontSize: 13}}>
          <Icons.AlertTriangle size={14}/> {error}
        </div>
      </>
    );
  }
  if (!data) return <div style={{padding: 60, textAlign: "center", color: "var(--text-3)"}}>Loading machine…</div>;

  const cur = data.current;
  const counts = cur?.findings || {};
  const newOnes = cur && !cur.baseline ? findings.filter(f => f.isNew) : [];
  const shown = sev ? findings.filter(f => f.severity === sev) : findings;

  return (
    <>
      <div className="ph">
        <div>
          <BackBar back={back} folder={folder}>
            <span className="tag"><Icons.Server size={11}/> Machine</span>
            <ContextChips context={data.context}/>
          </BackBar>
          <h1 style={{display: "flex", alignItems: "baseline", gap: 12}}>
            {data.name || <span className="mono">{data.target}</span>}
            {data.name && <span className="mono muted" style={{fontSize: 15, fontWeight: 400}}>{data.target}</span>}
          </h1>
          <div className="sub">
            {data.folders.length > 0 && <>In {data.folders.map(f => f.name).join(", ")} · </>}
            {data.summary.scans} scan{data.summary.scans === 1 ? "" : "s"}
            {data.summary.first_scan_at && <> since {new Date(data.summary.first_scan_at).toLocaleDateString()}</>}
            {cur && <> · last result {when(cur.scanned_at)}</>}
          </div>
        </div>
        <div className="actions">
          {data.target_id != null && <ContextSummary kind="target" id={data.target_id} title={data.name || data.target} onChanged={refresh}/>}
          {canEdit() && network.loaded && !network.device && (
            <button className="btn" onClick={() => setSettingUp(true)} title="Firewall, switch…: sign in to it over SSH"><Icons.Settings size={14}/> Set up as network device</button>
          )}
          <button className="btn" onClick={refresh}><Icons.Refresh size={14}/> Refresh</button>
          {canEdit() && <button className="btn btn-primary" onClick={() => setScanning(true)}><Icons.Play size={14}/> Scan now</button>}
        </div>
      </div>

      {error && <div style={{color: "var(--err)", marginBottom: 14, fontSize: 13}}><Icons.AlertTriangle size={13}/> {error}</div>}
      {active && (
        <div className="card" style={{padding: "10px 14px", marginBottom: 14, fontSize: 12.5, color: "var(--text-2)", display: "flex", gap: 8, alignItems: "center"}}>
          <Icons.Activity size={13} color="var(--brand)"/> {data.summary.active} scan{data.summary.active === 1 ? "" : "s"} in progress — this page refreshes on its own.
        </div>
      )}

      {network.device && <NetworkDeviceCard key={network.device.id} device={network.device} setDevice={network.setDevice} edit={() => setSettingUp(true)}/>}

      <div className="grid-stat" style={{gridTemplateColumns: "repeat(6, 1fr)", marginBottom: 20}}>
        <div className="stat brand" style={{cursor: cur ? "pointer" : "default"}}
             onClick={() => { if (cur) { setTab("findings"); setSev(""); } }} title={cur ? "Show all the findings" : undefined}>
          <div className="accent-bar"/>
          <div className="label"><Icons.Shield size={12}/> Open findings</div>
          <div className="value">{cur ? cur.total : "—"}</div>
          <div className="delta flat">{changeText(cur)}</div>
        </div>
        {["critical", "high", "medium", "low"].map(s => (
          <div key={s} className={`stat ${s}`} style={{cursor: cur ? "pointer" : "default"}}
               onClick={() => { if (cur) { setTab("findings"); setSev(s); } }} title={cur ? `Show the ${s} findings` : undefined}>
            <div className="accent-bar"/>
            <div className="label">{SEV_LABEL[s]}</div>
            <div className="value">{cur ? counts[s] || 0 : "—"}</div>
            {s === "critical" && cur?.kev > 0 && <div className="delta up">{cur.kev} known exploited (KEV)</div>}
          </div>
        ))}
        <div className="stat neutral">
          <div className="accent-bar"/>
          <div className="label"><Icons.Scan size={12}/> Scans</div>
          <div className="value">{data.summary.scans}</div>
          <div className="delta flat">{data.summary.done} done{data.summary.failed > 0 ? ` · ${data.summary.failed} failed` : ""}</div>
        </div>
      </div>

      <div className="grid-2" style={{marginBottom: 16}}>
        <div className="card">
          <div className="card-head">
            <div>
              <div className="card-title">Findings per scan</div>
              <div className="card-sub">{trend.length
                ? <>Last {trend.length} completed scan{trend.length === 1 ? "" : "s"} · click a bar to open the scan</>
                : "Each completed scan, by severity"}</div>
            </div>
            {trend.length > 0 && <Legend/>}
          </div>
          <div className="card-body">
            {trend.length === 0
              ? <EmptyNote>No completed scan of this machine yet.</EmptyNote>
              : <TrendChart points={trend} openJob={openJob}/>}
          </div>
        </div>
        <div className="card">
          <div className="card-head">
            <div>
              <div className="card-title">Current exposure</div>
              <div className="card-sub">{cur ? <>{cur.job_ids.length > 1 ? "Scans" : "Scan"} <span className="mono">{cur.job_ids.map(id => `#${id}`).join(" and ")}</span></> : "No completed scan"}</div>
            </div>
            {cur && <Risk score={cur.max_risk}/>}
          </div>
          <div className="card-body">
            {!cur ? <EmptyNote>Launch a scan to see this machine's exposure.</EmptyNote> : (
              <div style={{display: "flex", gap: 20, alignItems: "center"}}>
                {cur.total > 0
                  ? <Donut size={128} segments={["critical", "high", "medium", "low", "info"].map(s => ({ value: counts[s] || 0, color: SEV_COLOR[s] }))}/>
                  : <div style={{width: 128, height: 128, borderRadius: "50%", border: "16px solid var(--surface-2)", display: "grid", placeItems: "center", color: "var(--sev-low)", flexShrink: 0}}
                         title="The last scan found nothing"><Icons.Check size={26}/></div>}
                <div style={{flex: 1, display: "flex", flexDirection: "column", gap: 6, fontSize: 12.5}}>
                  {["critical", "high", "medium", "low", "info"].map(s => (
                    <div key={s} style={{display: "flex", alignItems: "center", gap: 8}}>
                      <Pip s={s}/><span style={{flex: 1, color: "var(--text-2)"}}>{SEV_LABEL[s]}</span>
                      <span className="mono" style={{color: "var(--text-0)", fontWeight: 600}}>{counts[s] || 0}</span>
                    </div>
                  ))}
                  <div style={{borderTop: "1px dashed var(--line)", marginTop: 4, paddingTop: 8, display: "flex", gap: 6, flexWrap: "wrap"}}>
                    {["P1", "P2", "P3", "P4"].map(p => (
                      <span key={p} style={{display: "inline-flex", alignItems: "center", gap: 4}} title={`Business priority ${p}`}>
                        <Prio p={p}/><span className="mono" style={{fontSize: 12}}>{cur.priorities?.[p] || 0}</span>
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="grid-2-eq" style={{marginBottom: 16}}>
        <div className="card">
          <div className="card-head">
            <div>
              <div className="card-title">Since the previous scan</div>
              <div className="card-sub">{changeText(cur) || "Compares the last two completed scans"}</div>
            </div>
          </div>
          <div className="card-body flush">
            {!cur || cur.baseline ? <EmptyNote>{cur ? "First completed scan: nothing to compare yet." : "No completed scan yet."}</EmptyNote>
              : newOnes.length === 0 && data.fixed_findings.length === 0 ? <EmptyNote>No change: the same findings as the previous scan.</EmptyNote>
              : (
                <table className="tbl">
                  <tbody>
                    {newOnes.map(f => (
                      <tr key={`n${f.id}`} className="clickable" onClick={() => openDrawer(f)}>
                        <td style={{width: 70}}><span className="tag brand" style={{fontSize: 10.5}}>New</span></td>
                        <td style={{width: 90}}><Sev s={f.severity}/></td>
                        <td>{f.title}</td>
                      </tr>
                    ))}
                    {data.fixed_findings.map(f => (
                      <tr key={`f${f.id}`} className="clickable" onClick={() => openJob(f.job_id)} title={`Reported by scan #${f.job_id}`}>
                        <td style={{width: 70}}><span className="tag" style={{fontSize: 10.5, color: "var(--ok, var(--sev-low))"}}><Icons.Check size={10}/> Fixed</span></td>
                        <td style={{width: 90}}><Sev s={f.severity}/></td>
                        <td style={{color: "var(--text-2)", textDecoration: "line-through"}}>{f.title}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
          </div>
        </div>
        <div className="card">
          <div className="card-head">
            <div>
              <div className="card-title">Exposed services</div>
              <div className="card-sub">Open ports seen by the last scan's port discovery</div>
            </div>
            {data.services.length > 0 && <span className="tag">{data.services.length} open</span>}
          </div>
          <div className="card-body flush">
            {data.services.length === 0 ? <EmptyNote>{cur ? "No port discovery in the last scan." : "No completed scan yet."}</EmptyNote> : (
              <table className="tbl">
                <thead><tr><th style={{width: 90}}>Port</th><th style={{width: 140}}>Service</th><th>Banner</th></tr></thead>
                <tbody>
                  {data.services.map(s => (
                    <tr key={`${s.port}/${s.protocol}`}>
                      <td className="mono">{s.port}/{s.protocol}</td>
                      <td>{s.service && s.service !== "unknown" ? s.service : <span className="muted">—</span>}</td>
                      <td className="mono muted" style={{fontSize: 11.5, maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap"}} title={s.banner || ""}>{s.banner || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>

      <div className="card">
        <div className="toolbar">
          <div className="left">
            <div className="tabs">
              <button className={`tab ${tab === "scans" ? "active" : ""}`} onClick={() => setTab("scans")}>Scan history <span className="badge">{data.jobs.length}</span></button>
              <button className={`tab ${tab === "findings" ? "active" : ""}`} onClick={() => setTab("findings")}>Current findings <span className="badge">{findings.length}</span></button>
            </div>
          </div>
          {tab === "findings" && findings.length > 0 && (
            <div className="right" style={{display: "flex", gap: 4}}>
              {["", "critical", "high", "medium", "low", "info"].map(s => (
                <button key={s || "all"} className={`btn btn-sm ${sev === s ? "" : "btn-ghost"}`} onClick={() => setSev(s)}>
                  {s ? <><Pip s={s}/> {SEV_LABEL[s]}</> : "All"}
                </button>
              ))}
            </div>
          )}
        </div>
        <div className="card-body flush">
          {tab === "scans" && (data.jobs.length === 0 ? <EmptyNote>This machine has not been scanned yet.</EmptyNote> : (
            <table className="tbl">
              <thead>
                <tr>
                  <th style={{width: 70}}>Job</th><th style={{width: 140}}>Started</th><th>Folder</th><th>Profile</th>
                  <th style={{width: 110}}>Runs on</th><th style={{width: 100}}>Status</th><th style={{width: 90}}>Duration</th>
                  <th style={{width: 210}}>Findings</th><th style={{width: 110}}>Change</th>
                </tr>
              </thead>
              <tbody>
                {data.jobs.map(j => (
                  <tr key={j.id} className="clickable" onClick={() => openJob(j.id)}>
                    <td><span className="mono" style={{color: "var(--brand-text)"}}>#{j.id}</span></td>
                    <td className="muted" style={{fontSize: 12, whiteSpace: "nowrap"}}>{when(j.created_at)}</td>
                    <td style={{fontSize: 12.5, color: "var(--text-2)"}}>{j.asset_name || "—"}</td>
                    <td style={{fontSize: 12.5, color: "var(--text-2)"}}>{j.profile_name || (j.profile_id ? `#${j.profile_id}` : j.scan_type === "network_device" ? "Device checks" : "—")}</td>
                    <td style={{fontSize: 12, color: "var(--text-2)"}}>{j.runs_on === "probe" ? (j.probe_name || "probe") : "platform"}</td>
                    <td><Status s={j.status}/></td>
                    <td className="mono muted" style={{fontSize: 12, whiteSpace: "nowrap"}}>{formatDuration(j.duration_s)}</td>
                    <td><FindingCounts job={j}/></td>
                    <td><Change job={j}/></td>
                  </tr>
                ))}
              </tbody>
            </table>
          ))}
          {tab === "findings" && (findings.length === 0 ? <EmptyNote>{cur ? "The last scan found nothing." : "No completed scan yet."}</EmptyNote> : (
            <table className="tbl">
              <thead>
                <tr>
                  <th style={{width: 90}}>Severity</th><th style={{width: 50}}>Prio</th><th>Finding</th>
                  <th style={{width: 120}}>Risk</th><th style={{width: 100}}>Open for</th><th style={{width: 90}}>Seen in</th>
                </tr>
              </thead>
              <tbody>
                {shown.map(f => (
                  <tr key={f.id} className="clickable" onClick={() => openDrawer(f)}>
                    <td><Sev s={f.severity}/></td>
                    <td><Prio p={f.priority}/></td>
                    <td>
                      <div style={{color: "var(--text-0)"}}>{f.title}</div>
                      <div style={{display: "flex", gap: 6, marginTop: 2, fontSize: 11}}>
                        <span className="mono muted">{f.plugin}</span>
                        {f.cve && <span className="mono" style={{color: "var(--brand-text)"}}>{f.cve}</span>}
                        {f.kev && <span className="tag" style={{height: 16, fontSize: 10, color: "var(--sev-critical)"}}>KEV</span>}
                      </div>
                    </td>
                    <td><Risk score={f.risk}/></td>
                    <td className="muted" style={{fontSize: 12}} title={f.firstSeen ? `First seen ${when(f.firstSeen)}` : ""}>{age(f.firstSeen)}</td>
                    <td className="mono muted" style={{fontSize: 12}}>{f.seenIn} scan{f.seenIn === 1 ? "" : "s"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ))}
        </div>
      </div>

      {settingUp && (
        <NetworkDeviceModal assetId={assetId} target={target} device={network.device} vendors={network.vendors} kinds={network.kinds}
                            close={() => setSettingUp(false)}
                            onSaved={(device) => { network.setDevice(device); setSettingUp(false); refresh(); }}/>
      )}
      {scanning && (
        <NewScanModal close={() => setScanning(false)} preselectedAsset={folder || undefined} initialTarget={data.target}
                      onCreated={() => { setScanning(false); setTab("scans"); refresh(); }}/>
      )}
    </>
  );
}

function BackBar({ back, folder, children }) {
  return (
    <div style={{display: "flex", alignItems: "center", gap: 10, marginBottom: 6, flexWrap: "wrap"}}>
      <button className="btn btn-ghost btn-sm" onClick={back}>
        <Icons.ChevronRight size={12} style={{transform: "rotate(180deg)"}}/> {folder?.name || "Folder"}
      </button>
      {children}
    </div>
  );
}

function EmptyNote({ children }) {
  return <div style={{padding: 28, textAlign: "center", color: "var(--text-3)", fontSize: 13}}>{children}</div>;
}

function changeText(cur) {
  if (!cur) return "";
  if (cur.baseline) return "first completed scan";
  if (!cur.new && !cur.fixed) return "no change since previous scan";
  const parts = [cur.new && `${cur.new} new`, cur.fixed && `${cur.fixed} fixed`].filter(Boolean);
  return `${parts.join(" · ")} since previous scan`;
}

function FindingCounts({ job }) {
  if (job.status !== "done" && job.total === 0) return <span className="muted">—</span>;
  const parts = severityParts(job.findings);
  return (
    <div style={{display: "flex", alignItems: "center", gap: 10}}>
      <span className="mono" style={{color: "var(--text-0)", fontWeight: 600, minWidth: 22}}>{job.total}</span>
      <span style={{display: "flex", gap: 8, fontSize: 11, fontFamily: "var(--font-mono)", color: "var(--text-3)"}}>
        {parts.filter(p => p.severity !== "info").map(p => <span key={p.severity} title={SEV_LABEL[p.severity]}><Pip s={p.severity}/> {p.count}</span>)}
      </span>
    </div>
  );
}

function Change({ job }) {
  if (job.baseline) return <span className="muted" style={{fontSize: 12}}>baseline</span>;
  if (job.new == null) return <span className="muted">—</span>;
  if (!job.new && !job.fixed) return <span className="muted" style={{fontSize: 12}}>no change</span>;
  return (
    <span className="mono" style={{fontSize: 12, display: "inline-flex", gap: 8}}>
      {job.new > 0 && <span style={{color: "var(--sev-high)"}} title="New findings">+{job.new}</span>}
      {job.fixed > 0 && <span style={{color: "var(--sev-low)"}} title="Fixed findings">−{job.fixed}</span>}
    </span>
  );
}

function Legend() {
  return (
    <div style={{display: "flex", gap: 10, fontSize: 11, color: "var(--text-2)"}}>
      {TREND_SEVERITIES.map(s => (
        <span key={s} style={{display: "inline-flex", alignItems: "center", gap: 4}}>
          <span style={{width: 8, height: 8, borderRadius: 2, background: SEV_COLOR[s]}}/>{SEV_LABEL[s]}
        </span>
      ))}
    </div>
  );
}

// Stacked bars, one per completed scan: critical at the base, low on top.
function TrendChart({ points, openJob }) {
  const [hover, setHover] = useState(null);
  // Drawn at the card's own width: text keeps its size.
  const box = useRef(null);
  const [W, setW] = useState(640);
  useEffect(() => {
    const el = box.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([e]) => setW(Math.max(240, Math.round(e.contentRect.width))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const H = 190, PAD_L = 30, PAD_B = 22, PAD_T = 8;
  const plotH = H - PAD_B - PAD_T;
  const totals = points.map(p => TREND_SEVERITIES.reduce((s, k) => s + (p.counts[k] || 0), 0));
  // Three gridlines on whole numbers: 0, step, 2 × step.
  const step = Math.max(1, Math.ceil(Math.max(...totals) / 2));
  const max = 2 * step;
  const ticks = [0, step, max];
  const slot = (W - PAD_L) / points.length;
  const barW = Math.min(34, slot * 0.62);
  const y = (v) => PAD_T + plotH - (v / max) * plotH;
  const labelEvery = Math.ceil(points.length / 8);

  return (
    <div ref={box} style={{position: "relative"}}>
      <svg viewBox={`0 0 ${W} ${H}`} width={W} height={H} style={{display: "block", overflow: "visible"}}
           role="img" aria-label="Findings per completed scan, by severity">
        {ticks.map(t => (
          <g key={t}>
            <line x1={PAD_L} x2={W} y1={y(t)} y2={y(t)} stroke="var(--line)" strokeWidth="1" strokeDasharray={t ? "3 3" : undefined}/>
            <text x={PAD_L - 6} y={y(t) + 3} textAnchor="end" fontSize="10" fill="var(--text-3)" fontFamily="var(--font-mono)">{t}</text>
          </g>
        ))}
        {points.map((p, i) => {
          const x = PAD_L + i * slot + (slot - barW) / 2;
          let acc = 0;
          return (
            <g key={p.id} style={{cursor: "pointer"}} onClick={() => openJob(p.id)}
               onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}>
              <rect x={PAD_L + i * slot} y={PAD_T} width={slot} height={plotH} fill={hover === i ? "var(--surface-2)" : "transparent"}/>
              {TREND_SEVERITIES.map(s => {
                const v = p.counts[s] || 0;
                if (!v) return null;
                const top = y(acc + v), bottom = y(acc);
                acc += v;
                // A 2px surface gap between stacked segments.
                return <rect key={s} x={x} y={top} width={barW} height={Math.max(1, bottom - top - 2)} fill={SEV_COLOR[s]} rx="2"/>;
              })}
              {i % labelEvery === 0 && (
                <text x={x + barW / 2} y={H - 6} textAnchor="middle" fontSize="10" fill="var(--text-3)">
                  {p.at ? new Date(p.at).toLocaleDateString("en-US", { month: "short", day: "numeric" }) : `#${p.id}`}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      {hover != null && <TrendTip point={points[hover]} x={PAD_L + (hover + 0.5) * slot} gap={barW / 2 + 10} width={W}/>}
    </div>
  );
}

// Beside the hovered bar, never over it.
function TrendTip({ point, x, gap, width }) {
  const flip = x > width * 0.65;
  return (
    <div style={{
      position: "absolute", top: 4, left: x, transform: flip ? `translateX(calc(-100% - ${gap}px))` : `translateX(${gap}px)`,
      background: "var(--surface-0)", border: "1px solid var(--line-strong, var(--line))", borderRadius: 6,
      padding: "8px 10px", fontSize: 11.5, minWidth: 150, pointerEvents: "none", boxShadow: "0 6px 20px rgba(0,0,0,.25)", zIndex: 2,
    }}>
      <div style={{fontWeight: 600, color: "var(--text-0)", marginBottom: 6}}>
        Scan <span className="mono">#{point.id}</span> <span className="muted" style={{fontWeight: 400}}>· {when(point.at)}</span>
      </div>
      {["critical", "high", "medium", "low", "info"].map(s => (
        <div key={s} style={{display: "flex", alignItems: "center", gap: 6, color: "var(--text-2)"}}>
          <Pip s={s}/><span style={{flex: 1}}>{SEV_LABEL[s]}</span><span className="mono" style={{color: "var(--text-0)"}}>{point.counts[s] || 0}</span>
        </div>
      ))}
      <div style={{borderTop: "1px solid var(--line)", marginTop: 6, paddingTop: 5, display: "flex", color: "var(--text-2)"}}>
        <span style={{flex: 1}}>Total</span><span className="mono" style={{color: "var(--text-0)", fontWeight: 600}}>{point.total}</span>
      </div>
    </div>
  );
}
