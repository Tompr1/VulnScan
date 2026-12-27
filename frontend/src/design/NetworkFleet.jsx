// Assets → Network devices: every network device of the client, what needs
// attention first, readings of several at once, their schedule, the report.
// Data: /assets/devices (routes_network_devices).
import React, { useState, useEffect, useCallback, useMemo, useRef } from "react";
import { Icons, Pip } from "./icons.jsx";
import { networkDevicesApi, canEdit } from "../api.js";
import { Grade } from "./NetworkDevice.jsx";
import {
  FLEET_FILTERS, READ_EVERY, deviceState, filterFleet, fleetFigures, isTesting, nextReadText, readingsStarted, withBuild,
} from "./networkDevicesModel.js";

const TONE = { ok: "var(--text-3)", warn: "var(--warn)", err: "var(--err)", wait: "var(--brand)", idle: "var(--text-3)" };
const SEVERITIES = ["critical", "high", "medium", "low"];
const FOLLOW_MS = 4000;
const SCAN_AFTER_MS = [3000, 10000, 30000];  // the scan of what was read comes a little later

export function NetworkFleet({ openTarget }) {
  const [devices, setDevices] = useState(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState(null);  // { text, skipped }
  const [busy, setBusy] = useState(false);
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState("all");
  const [selected, setSelected] = useState(() => new Set());

  const refresh = useCallback(async () => {
    try { setDevices(await networkDevicesApi.list()); setError(""); }
    catch (e) { setError(e.message); }
  }, []);
  useEffect(() => { refresh(); }, [refresh]);

  // Follow the readings in progress.
  const reading = (devices || []).some(isTesting);
  const followed = useRef(false);
  useEffect(() => {
    if (reading) {
      followed.current = true;
      const timer = setInterval(refresh, FOLLOW_MS);
      return () => clearInterval(timer);
    }
    if (!followed.current) return;
    followed.current = false;
    const timers = SCAN_AFTER_MS.map(ms => setTimeout(refresh, ms));
    return () => timers.forEach(clearTimeout);
  }, [reading, refresh]);

  const shown = useMemo(() => filterFleet(devices, { q, filter }), [devices, q, filter]);
  const figures = useMemo(() => fleetFigures(devices), [devices]);
  // Only what is on screen: never act on a row the filter hides.
  const chosen = shown.filter(d => selected.has(d.id)).map(d => d.id);
  const allChosen = shown.length > 0 && chosen.length === shown.length;
  const toggle = (id) => setSelected(s => { const n = new Set(s); if (!n.delete(id)) n.add(id); return n; });

  const run = async (action) => {
    setBusy(true); setError(""); setNotice(null);
    try { setNotice(await action()); await refresh(); }
    catch (e) { setError(e.message); }
    setBusy(false);
  };
  const read = () => run(async () => readingsStarted(await networkDevicesApi.checkMany(chosen)));
  const schedule = (days) => run(async () => {
    const { updated } = await networkDevicesApi.schedule(chosen, days);
    return { text: `${updated} device${updated === 1 ? "" : "s"}: ${READ_EVERY.find(o => o.days === days).label.toLowerCase()}.`, skipped: [] };
  });
  const report = (format) => run(async () => { await networkDevicesApi.report(format); return null; });

  if (!devices) {
    return error
      ? <div style={{color: "var(--err)", fontSize: 13}}><Icons.AlertTriangle size={13}/> {error}</div>
      : <div style={{padding: 60, textAlign: "center", color: "var(--text-3)"}}>Loading network devices…</div>;
  }
  if (!devices.length) {
    return (
      <div className="card" style={{padding: 40, textAlign: "center", color: "var(--text-3)"}}>
        <Icons.Server size={28}/>
        <div style={{fontSize: 14, color: "var(--text-1)", marginTop: 12, fontWeight: 500}}>No network device yet</div>
        <div style={{fontSize: 13, marginTop: 4}}>Open a firewall or a switch in its folder, then choose “Set up as network device”.</div>
      </div>
    );
  }
  return (
    <>
      <div className="grid-stat" style={{gridTemplateColumns: "repeat(4, 1fr)", marginBottom: 20}}>
        <Figure tone="brand" label="Network devices" value={figures.total} note={`${figures.read} read`}/>
        <Figure tone="critical" label="Exploited vulnerability" value={figures.exploited} note="known to be used by attackers"/>
        <Figure tone="high" label="Out of support" value={figures.unsupported} note="no more security updates"/>
        <Figure tone="medium" label="Configuration D or below" value={figures.weak} note={`of ${figures.scored} scored`}/>
      </div>

      {error && <div role="alert" style={{color: "var(--err)", marginBottom: 14, fontSize: 13}}><Icons.AlertTriangle size={13}/> {error}</div>}
      {notice && (
        <div className="card" role="status" style={{padding: "10px 14px", marginBottom: 14, fontSize: 13, color: "var(--text-1)"}}>
          {notice.text}
          {notice.skipped.map(s => <div key={s.id} style={{color: "var(--warn)", marginTop: 4}}><span className="mono">{s.target}</span> not read: {s.reason}</div>)}
        </div>
      )}

      <div style={{display: "flex", gap: 8, alignItems: "center", marginBottom: 12, flexWrap: "wrap"}}>
        <div className="field" style={{width: 240}}>
          <Icons.Search size={14} className="icon"/>
          <input aria-label="Search network devices" placeholder="Name, address, version…" value={q} onChange={e => setQ(e.target.value)}/>
        </div>
        <select aria-label="Show" className="form-input" style={{width: 200}} value={filter} onChange={e => setFilter(e.target.value)}>
          {FLEET_FILTERS.map(f => <option key={f.id} value={f.id}>{f.label}</option>)}
        </select>
        <div style={{marginLeft: "auto", display: "flex", gap: 8, alignItems: "center"}}>
          {canEdit() && <>
            <button className="btn btn-sm btn-primary" onClick={read} disabled={busy || !chosen.length}><Icons.Play size={12}/> Read {chosen.length || ""} selected</button>
            <select aria-label="Read automatically" className="form-input" style={{width: 190}} value="" disabled={busy || !chosen.length}
                    onChange={e => schedule(Number(e.target.value))}>
              <option value="" disabled>Read automatically…</option>
              {READ_EVERY.map(o => <option key={o.days} value={o.days}>{o.label}</option>)}
            </select>
          </>}
          <select aria-label="Download the report" className="form-input" style={{width: 170}} value="" disabled={busy} onChange={e => report(e.target.value)}>
            <option value="" disabled>Download report…</option>
            <option value="pdf">PDF</option><option value="xlsx">Excel</option><option value="csv">CSV</option>
          </select>
        </div>
      </div>

      <div className="card">
        <div className="card-body flush" style={{overflowX: "auto"}}>
          <table className="tbl">
            <thead><tr>
              {canEdit() && <th style={{width: 34}}><input type="checkbox" aria-label="Select all" checked={allChosen}
                  onChange={() => setSelected(new Set(allChosen ? [] : shown.map(d => d.id)))}/></th>}
              <th>Device</th><th>System</th><th style={{width: 130}}>Known CVEs</th><th style={{width: 130}}>To fix</th>
              <th style={{width: 110}}>Configuration</th><th>Last reading</th><th style={{width: 130}}>Next reading</th>
            </tr></thead>
            <tbody>
              {shown.map(d => <Row key={d.id} device={d} open={() => openTarget(d.asset_id, d.target)} selected={selected.has(d.id)} toggle={() => toggle(d.id)}/>)}
              {!shown.length && <tr><td colSpan={8} style={{padding: 30, textAlign: "center", color: "var(--text-3)"}}>No device matches.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}

function Figure({ tone, label, value, note }) {
  return <div className={`stat ${tone}`}><div className="accent-bar"/><div className="label">{label}</div><div className="value">{value}</div><div className="delta flat">{note}</div></div>;
}

function Row({ device: d, open, selected, toggle }) {
  const state = deviceState(d);
  const sub = {fontSize: 11.5, color: "var(--text-3)", marginTop: 2};
  return (
    <tr className="clickable" onClick={open}>
      {canEdit() && <td onClick={e => e.stopPropagation()}><input type="checkbox" aria-label={`Select ${d.name}`} checked={selected} onChange={toggle}/></td>}
      <td>
        <button className="btn-link" style={{background: "none", border: 0, padding: 0, font: "inherit", color: "var(--text-0)", fontWeight: 500, cursor: "pointer"}}
                onClick={e => { e.stopPropagation(); open(); }}>{d.name}</button>
        <div style={sub}><span className="mono">{d.target}</span> · {d.folder}</div>
      </td>
      <td>
        {d.identity ? <>
          {d.identity.platform_label} <span className="mono" title={withBuild(d.identity)}>{d.identity.version}</span>
          {d.support && <div style={{...sub, color: d.support === "ended" ? "var(--err)" : "var(--warn)"}}>{d.support === "ended" ? "No longer supported" : "Support ends soon"}</div>}
        </> : <span className="muted">{d.vendor_label} · {d.kind_label}</span>}
      </td>
      <td>
        {!d.findings ? <span className="muted">—</span> : d.cves == null ? <span className="muted">Not checked</span> : d.cves || "None"}
        {d.exploited && <div style={{...sub, color: "var(--err)"}}>Exploited (KEV)</div>}
      </td>
      <td className="mono" style={{fontSize: 12}}>
        {!d.findings ? <span className="muted">—</span>
          : SEVERITIES.some(s => d.findings[s]) ? SEVERITIES.filter(s => d.findings[s]).map(s => <span key={s} title={s} style={{marginRight: 8}}><Pip s={s}/> {d.findings[s]}</span>)
          : "None"}
      </td>
      <td>{d.configuration_score ? <><Grade value={d.configuration_score.grade}/> <span className="muted">{d.configuration_score.score}/100</span></>
        : <span className="muted">{d.read_configuration ? "No score yet" : "Not read"}</span>}</td>
      <td style={{fontSize: 12.5}}>
        {d.identity ? new Date(d.identity.read_at).toLocaleString() : <span className="muted">Never</span>}
        {state.text && <div style={{...sub, color: TONE[state.tone]}} title={d.check?.detail || undefined}>{state.text}</div>}
      </td>
      <td className="muted" style={{fontSize: 12.5}}>{nextReadText(d)}</td>
    </tr>
  );
}
