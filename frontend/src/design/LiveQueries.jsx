// Live queries: asking the client's osquery devices a question now — one
// device, some, one system or the whole fleet — and watching answers arrive.
// The validated queries are for analysts and administrators; writing SQL is
// for administrators, and goes to the activity log.
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Icons } from "./icons.jsx";
import { canEdit, isAdmin, liveQueriesApi, osqueryApi } from "../api.js";
import { seenText } from "./probesModel.js";
import { deviceName, filterItems, osLabel } from "./osqueryModel.js";
import {
  LIFETIMES, activeNodes, answerState, askBody, catalogGroups, deviceNote, filterRows, missing, outdatedNodes, progress,
  queryState, resultColumns, sortedDevices, systemsText, targetOptions, targetText,
} from "./liveQueriesModel.js";

const POLL_OPEN_MS = 2000;
const POLL_LIST_MS = 15000;
const SHOWN_ROWS = 500;

export function LiveQueriesPage({ deviceId = null }) {
  const [catalog, setCatalog] = useState([]);
  const [nodes, setNodes] = useState(null);
  const [queries, setQueries] = useState([]);
  const [openedId, setOpenedId] = useState(null);
  const [error, setError] = useState("");

  const refresh = useCallback(async () => {
    try {
      const [n, q] = await Promise.all([osqueryApi.nodes(), liveQueriesApi.list()]);
      setNodes(n); setQueries(q); setError("");
    } catch (e) { setError(e.message); }
  }, []);
  useEffect(() => {
    liveQueriesApi.catalog().then(setCatalog).catch(e => setError(e.message));
    refresh();
    const t = setInterval(refresh, POLL_LIST_MS);
    return () => clearInterval(t);
  }, [refresh]);

  const active = activeNodes(nodes);
  const outdated = outdatedNodes(nodes);
  const asked = (query) => { setOpenedId(query.id); refresh(); };

  return (
    <>
      <div className="ph">
        <div>
          <h1>Live queries</h1>
          <div className="sub">
            Ask this client's computers a question now, through their osquery agent. Each device comes for its questions
            every minute; one that is off answers when it is back, as long as the query is open.
          </div>
        </div>
      </div>
      {error && <div style={{color: "var(--err)", fontSize: 13, marginBottom: 12}}><Icons.AlertTriangle size={13}/> {error}</div>}
      {!nodes ? <div className="muted" style={{fontSize: 13}}>{error ? "" : "Loading…"}</div> : !active.length ? (
        <div className="card"><div className="empty">
          <div className="empty-icon"><Icons.Monitor size={20}/></div>
          <div className="empty-title">No active osquery device</div>
          <div className="empty-body">An administrator turns osquery on in Settings &gt; osquery agents and installs it on the client's computers.</div>
        </div></div>
      ) : (
        <>
          {outdated.length > 0 && (
            <div style={{fontSize: 12.5, color: "var(--sev-high)", marginBottom: 12}}>
              <Icons.AlertTriangle size={12}/> {outdated.length} of {active.length} active device{active.length > 1 ? "s have" : " has"} never
              come for live queries. If installed before this feature, run the client's installer on {outdated.length > 1 ? "them" : "it"} again
              (Settings &gt; osquery agents): inventory keeps working meanwhile.
            </div>
          )}
          {canEdit() && <AskCard catalog={catalog} nodes={nodes} deviceId={deviceId} onAsked={asked}/>}
          {openedId != null && <ResultCard key={openedId} id={openedId} close={() => setOpenedId(null)} onChanged={refresh}/>}
          <HistoryCard queries={queries} openedId={openedId} open={setOpenedId}/>
        </>
      )}
    </>
  );
}

// ── Asking ──────────────────────────────────────────────────────────────────

const labelStyle = { fontSize: 12, color: "var(--text-3)", display: "flex", flexDirection: "column", gap: 5 };

function AskCard({ catalog, nodes, deviceId, onAsked }) {
  const [mode, setMode] = useState("catalog");
  const [queryId, setQueryId] = useState("");
  const [value, setValue] = useState("");
  const [sql, setSql] = useState("");
  const [title, setTitle] = useState("");
  const [target, setTarget] = useState(deviceId != null ? "devices" : "all");
  const [nodeIds, setNodeIds] = useState(deviceId != null ? [deviceId] : []);
  const [minutes, setMinutes] = useState(60);
  const [showSql, setShowSql] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const query = catalog.find(q => q.id === queryId) || null;
  const options = targetOptions(nodes);
  const wanted = { mode, query, value, sql, title, target, nodeIds, minutes, options };
  const lacking = missing(wanted);

  const ask = async (e) => {
    e.preventDefault();
    if (lacking || busy) return;
    setBusy(true); setError("");
    try { onAsked(await (mode === "sql" ? liveQueriesApi.askSql : liveQueriesApi.ask)(askBody(wanted))); }
    catch (err) { setError(err.message); } finally { setBusy(false); }
  };

  return (
    <form className="card" style={{marginBottom: 16}} onSubmit={ask}>
      <div className="card-head">
        <div className="card-title">New query</div>
        {isAdmin() && (
          <div className="tabs" style={{marginLeft: "auto"}}>
            <button type="button" className={`tab ${mode === "catalog" ? "active" : ""}`} onClick={() => setMode("catalog")}>Validated queries</button>
            <button type="button" className={`tab ${mode === "sql" ? "active" : ""}`} onClick={() => setMode("sql")}>SQL</button>
          </div>
        )}
      </div>
      <div className="card-body" style={{display: "flex", flexDirection: "column", gap: 14}}>
        {mode === "catalog" ? (
          <>
            <div style={{display: "flex", gap: 12, flexWrap: "wrap"}}>
              <label style={{...labelStyle, flex: "1 1 280px"}}>Question
                <select className="form-input" value={queryId} onChange={e => { setQueryId(e.target.value); setValue(""); setError(""); }}>
                  <option value="">Choose…</option>
                  {catalogGroups(catalog).map(group => (
                    <optgroup key={group.category} label={group.category}>
                      {group.queries.map(q => <option key={q.id} value={q.id}>{q.title}</option>)}
                    </optgroup>
                  ))}
                </select>
              </label>
              {query?.parameter && (
                <label style={{...labelStyle, flex: "1 1 280px"}}>{query.parameter.label}
                  <input className="form-input" value={value} placeholder={query.parameter.placeholder} maxLength={400} onChange={e => setValue(e.target.value)}/>
                </label>
              )}
            </div>
            {query && (
              <div style={{fontSize: 12.5, color: "var(--text-2)"}}>
                {query.description} <span className="muted">{systemsText(query.sql)}.</span>{" "}
                <button type="button" className="btn btn-ghost btn-sm" onClick={() => setShowSql(s => !s)}><Icons.Code size={12}/> {showSql ? "Hide" : "Show"} the SQL</button>
                {showSql && Object.entries(query.sql).map(([system, text]) => (
                  <div key={system} style={{marginTop: 6}}><span className="muted" style={{fontSize: 11}}>{systemsText({ [system]: text })}</span><Sql text={text}/></div>
                ))}
              </div>
            )}
          </>
        ) : (
          <>
            <label style={labelStyle}>Title (optional)
              <input className="form-input" value={title} maxLength={255} placeholder="What you are looking for" onChange={e => setTitle(e.target.value)}/>
            </label>
            <label style={labelStyle}>osquery SQL
              <textarea className="form-input mono" rows={5} value={sql} spellCheck={false} maxLength={4000} style={{height: "auto", padding: 10, fontSize: 12.5, resize: "vertical"}}
                        placeholder="SELECT name, version FROM programs WHERE publisher LIKE 'Oracle%'" onChange={e => setSql(e.target.value)}/>
            </label>
            <div style={{fontSize: 12, color: "var(--text-3)"}}>
              One SELECT, checked before any device sees it. Its text is recorded in the activity log, and only administrators read
              its answers. Tables that read secrets or files, or reach the network, are turned off on the devices.
            </div>
          </>
        )}
        <div style={{display: "flex", gap: 12, alignItems: "flex-end", flexWrap: "wrap"}}>
          <label style={{...labelStyle, flex: "0 1 260px"}}>Devices
            <select className="form-input" value={target} onChange={e => setTarget(e.target.value)}>
              {options.map(o => <option key={o.id} value={o.id} disabled={!o.count}>{o.label}</option>)}
            </select>
          </label>
          <label style={{...labelStyle, flex: "0 1 160px"}}>Open for
            <select className="form-input" value={minutes} onChange={e => setMinutes(Number(e.target.value))}>
              {LIFETIMES.map(l => <option key={l.minutes} value={l.minutes}>{l.label}</option>)}
            </select>
          </label>
          <button className="btn btn-primary" disabled={busy || !!lacking}>{busy ? <Icons.Refresh size={13} className="spin"/> : <Icons.Play size={13}/>} Ask</button>
          <span style={{fontSize: 12, color: error ? "var(--err)" : "var(--text-3)", alignSelf: "center"}}>{error || lacking}</span>
        </div>
        {target === "devices" && <DevicePicker nodes={nodes} chosen={nodeIds} setChosen={setNodeIds}/>}
      </div>
    </form>
  );
}

function DevicePicker({ nodes, chosen, setChosen }) {
  const [text, setText] = useState("");
  const active = activeNodes(nodes);
  const named = active.map(n => ({ id: n.id, name: deviceName(n), os: osLabel(n) }));
  // The ones already chosen stay in sight whatever is typed.
  const shown = [...named.filter(n => chosen.includes(n.id)), ...filterItems(named, text).filter(n => !chosen.includes(n.id))];
  const toggle = id => setChosen(chosen.includes(id) ? chosen.filter(c => c !== id) : [...chosen, id]);
  return (
    <div style={{border: "1px solid var(--line)", borderRadius: 8, padding: 10}}>
      <div className="field" style={{marginBottom: 8}}><Icons.Search size={13}/>
        <input value={text} placeholder="Find a device by name or system" aria-label="Find a device" onChange={e => setText(e.target.value)}/>
        <span className="muted" style={{fontSize: 11.5, whiteSpace: "nowrap"}}>{chosen.length} chosen</span>
      </div>
      <div style={{maxHeight: 180, overflowY: "auto", display: "flex", flexDirection: "column", gap: 2}}>
        {shown.slice(0, 200).map(n => (
          <label key={n.id} style={{display: "flex", gap: 8, alignItems: "center", fontSize: 12.5, color: "var(--text-1)", padding: "3px 4px"}}>
            <input type="checkbox" checked={chosen.includes(n.id)} onChange={() => toggle(n.id)}/>
            {n.name} <span className="muted" style={{fontSize: 11.5}}>{n.os}</span>
          </label>
        ))}
        {shown.length > 200 && <div className="muted" style={{fontSize: 11.5}}>{shown.length - 200} more: type part of a name</div>}
      </div>
    </div>
  );
}

function Sql({ text }) {
  return <pre className="mono" style={{fontSize: 11.5, whiteSpace: "pre-wrap", wordBreak: "break-word", margin: "2px 0 0", padding: "8px 10px", borderRadius: 6, background: "var(--surface-1)", color: "var(--text-1)"}}>{text}</pre>;
}

// ── One query and its answers ───────────────────────────────────────────────

function ResultCard({ id, close, onChanged }) {
  const [query, setQuery] = useState(null);
  const [tab, setTab] = useState("rows");
  const [filter, setFilter] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const open = query ? query.open : true;

  useEffect(() => {
    let live = true, timer = null;
    const load = async () => {
      try {
        const q = await liveQueriesApi.get(id);
        if (!live) return;
        setQuery(q); setError("");
        if (q.open) timer = setTimeout(load, POLL_OPEN_MS); else onChanged();
      } catch (e) {
        if (!live) return;
        setError(e.message); timer = setTimeout(load, POLL_LIST_MS);
      }
    };
    load();
    return () => { live = false; clearTimeout(timer); };
  }, [id, onChanged]);

  const act = async (name, run) => {
    setBusy(name); setError("");
    try { await run(); } catch (e) { setError(e.message); } finally { setBusy(""); }
  };
  const cancel = () => act("cancel", async () => { await liveQueriesApi.cancel(id); setQuery(await liveQueriesApi.get(id)); onChanged(); });

  const columns = useMemo(() => resultColumns(query?.rows), [query]);
  const rows = filterRows(query?.rows, filter);
  if (!query) return <div className="card" style={{marginBottom: 16}}><div className="card-body muted" style={{fontSize: 13}}>{error || "Loading…"}</div></div>;
  const p = progress(query), state = queryState(query);
  return (
    <div className="card" style={{marginBottom: 16}}>
      <div className="card-head" style={{gap: 10, flexWrap: "wrap"}}>
        <div style={{minWidth: 0}}>
          <div className="card-title">{query.title}{query.value ? <span className="muted" style={{fontWeight: 400}}> — {query.value}</span> : null}</div>
          <div className="card-sub">{targetText(query.target)} · asked by {query.created_by || "—"}, {seenText(query.created_at)}</div>
        </div>
        <span className={`status ${state.pill}`} style={{marginLeft: "auto"}}>{state.label}</span>
        {open && canEdit() && <button className="btn btn-sm" disabled={!!busy} onClick={cancel}><Icons.Stop size={12}/> Cancel</button>}
        <button className="btn btn-sm" disabled={!!busy || !query.row_count} onClick={() => act("export", () => liveQueriesApi.export(id))}><Icons.Download size={12}/> CSV</button>
        <button className="btn btn-ghost btn-icon btn-sm" onClick={close} aria-label="Close"><Icons.X size={14}/></button>
      </div>
      <div className="card-body" style={{display: "flex", flexDirection: "column", gap: 12}}>
        {error && <div style={{color: "var(--err)", fontSize: 12.5}}>{error}</div>}
        <div>
          <div role="progressbar" aria-valuenow={p.percent} aria-valuemin={0} aria-valuemax={100} style={{height: 5, borderRadius: 3, background: "var(--surface-2)", overflow: "hidden"}}>
            <div style={{width: `${p.percent}%`, height: "100%", background: "var(--brand)", transition: "width .3s"}}/>
          </div>
          <div style={{fontSize: 12, color: "var(--text-3)", marginTop: 5}}>{p.text}</div>
        </div>
        <div style={{display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap"}}>
          <div className="tabs">
            <button className={`tab ${tab === "rows" ? "active" : ""}`} onClick={() => setTab("rows")}>Answers ({query.row_count})</button>
            <button className={`tab ${tab === "devices" ? "active" : ""}`} onClick={() => setTab("devices")}>Devices ({query.devices.length})</button>
            <button className={`tab ${tab === "sql" ? "active" : ""}`} onClick={() => setTab("sql")}>SQL</button>
          </div>
          {tab === "rows" && query.rows.length > 0 && (
            <div className="field" style={{flex: "0 1 260px"}}><Icons.Search size={13}/>
              <input value={filter} placeholder="Filter the answers" aria-label="Filter the answers" onChange={e => setFilter(e.target.value)}/>
            </div>
          )}
        </div>
        {tab === "sql" && Object.entries(query.statements).map(([system, text]) => (
          <div key={system}><span className="muted" style={{fontSize: 11}}>{systemsText({ [system]: text })}</span><Sql text={text}/></div>
        ))}
        {tab === "devices" && <DevicesTable devices={query.devices}/>}
        {tab === "rows" && (!query.rows.length
          ? <div className="muted" style={{fontSize: 13}}>{open ? "No answer yet." : p.answered ? "The devices answered: nothing found." : "No device answered."}</div>
          : (
            <>
              <div style={{overflowX: "auto", maxHeight: 460, overflowY: "auto"}}>
                <table className="tbl">
                  <thead><tr><th>Device</th>{columns.map(c => <th key={c}>{c}</th>)}</tr></thead>
                  <tbody>
                    {rows.slice(0, SHOWN_ROWS).map((row, i) => (
                      <tr key={i}>
                        <td style={{whiteSpace: "nowrap", fontWeight: 500, color: "var(--text-0)"}}>{row.device}</td>
                        {columns.map(c => <td key={c} style={{fontSize: 12.5, maxWidth: 420, overflowWrap: "anywhere"}}>{row.values[c] ?? ""}</td>)}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {(rows.length > SHOWN_ROWS || query.row_count > query.rows.length) && (
                <div className="muted" style={{fontSize: 12}}>
                  {Math.min(rows.length, SHOWN_ROWS)} rows shown of {query.row_count}: the CSV file holds them all.
                </div>
              )}
            </>
          ))}
      </div>
    </div>
  );
}

function DevicesTable({ devices }) {
  return (
    <div style={{maxHeight: 460, overflowY: "auto"}}>
      <table className="tbl">
        <thead><tr><th>Device</th><th>State</th><th>Rows</th><th>Last seen</th><th/></tr></thead>
        <tbody>
          {sortedDevices(devices).map(d => {
            const state = answerState(d.state);
            return (
              <tr key={d.node_id}>
                <td style={{fontWeight: 500, color: "var(--text-0)"}}>{d.name}</td>
                <td><span className={`status ${state.pill}`}>{state.label}</span></td>
                <td className="num">{d.state === "answered" ? d.row_count : ""}</td>
                <td style={{fontSize: 12.5}}>{seenText(d.last_seen_at)}</td>
                <td style={{fontSize: 12.5, color: d.state === "failed" ? "var(--err)" : "var(--text-3)"}}>{deviceNote(d)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

// ── Queries asked before ────────────────────────────────────────────────────

function HistoryCard({ queries, openedId, open }) {
  if (!queries.length) return null;
  return (
    <div className="card">
      <div className="card-head"><div className="card-title">Recent queries</div></div>
      <div className="card-body flush">
        <table className="tbl">
          <thead><tr><th>Question</th><th>Devices</th><th>Answers</th><th>State</th><th>Asked</th></tr></thead>
          <tbody>
            {queries.map(q => {
              const state = queryState(q);
              return (
                <tr key={q.id} className="clickable" onClick={() => open(q.id)} style={q.id === openedId ? { background: "var(--surface-1)" } : undefined}>
                  <td><span style={{color: "var(--text-0)", fontWeight: 500}}>{q.title}</span>{q.value ? <span className="muted"> — {q.value}</span> : null}
                    {!q.catalog_id && <span className="muted" style={{fontSize: 11}}> · SQL</span>}</td>
                  <td style={{fontSize: 12.5}}>{targetText(q.target)}</td>
                  <td style={{fontSize: 12.5}}>{progress(q).text}</td>
                  <td><span className={`status ${state.pill}`}>{state.label}</span></td>
                  <td style={{fontSize: 12.5}}>{seenText(q.created_at)}<div className="muted" style={{fontSize: 11}}>{q.created_by}</div></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
