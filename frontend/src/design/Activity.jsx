import React, { useCallback, useEffect, useRef, useState } from "react";
import { Icons } from "./icons.jsx";
import { accessApi, activityApi } from "../api.js";
import {
  ALERT_CHANNELS, CATEGORY_LABELS, NO_FILTERS, PERIODS, activityQuery, browserName, channelConfig, detailLines, filterSessions,
  isFiltered, itemStatus, keptText, momentText, sessionLength, sessionStatus, summaryText, withCategory,
} from "./activityModel.js";
import { Modal, useSubmit } from "./Access.jsx";
import { seenText } from "./probesModel.js";

// Root > Activity (super admins): who did what, on which client, from where;
// who is signed in, with a way to sign them out; and the alerts raised on
// suspicious sign-ins, with where they are sent.

export function Activity() {
  const [tab, setTab] = useState("log");
  const [filters, setFilters] = useState(NO_FILTERS);
  const [session, setSession] = useState(null); // id of the session opened in the drawer
  const [choices, setChoices] = useState(null);
  const [problem, setProblem] = useState("");
  useEffect(() => { activityApi.choices().then(setChoices).catch(e => setProblem(e.message)); }, []);

  // "All its activity" of a session's account: the log, on that account.
  const showUser = (email) => { setSession(null); setFilters({ ...NO_FILTERS, period: "30d", user: email }); setTab("log"); };

  return (
    <>
      <div className="ph">
        <div>
          <h1>Activity</h1>
          <div className="sub">Who signed in, which client they opened and what they did there. Only super admins see this page{choices ? `; the log is ${keptText(choices.keep_days)}` : ""}.</div>
        </div>
        <div className="actions">
          <div className="tabs">
            <button className={`tab ${tab === "log" ? "active" : ""}`} onClick={() => setTab("log")}>Activity log</button>
            <button className={`tab ${tab === "sessions" ? "active" : ""}`} onClick={() => setTab("sessions")}>Sessions</button>
            <button className={`tab ${tab === "alerts" ? "active" : ""}`} onClick={() => setTab("alerts")}>Alerts</button>
          </div>
        </div>
      </div>
      <ErrorLine text={problem}/>
      {tab === "log" && <Log choices={choices || NO_CHOICES} filters={filters} setFilters={setFilters} openSession={setSession}/>}
      {tab === "sessions" && <Sessions openSession={setSession}/>}
      {tab === "alerts" && <Alerts openSession={setSession}/>}
      {session && <SessionDrawer key={session} id={session} close={() => setSession(null)} showUser={showUser}/>}
    </>
  );
}

const NO_CHOICES = { users: [], clients: [], actions: [] };

const ErrorLine = ({ text }) => text
  ? <div role="alert" style={{color: "var(--err)", margin: "0 0 14px", fontSize: 13}}><Icons.AlertTriangle size={13}/> {text}</div> : null;

/** The rows a query selects, a page at a time; the answer to an older query is dropped. */
function useActivity(query) {
  const [items, setItems] = useState(null);
  const [next, setNext] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const latest = useRef(0);

  const load = useCallback(async (before) => {
    const turn = ++latest.current;
    setLoading(true);
    try {
      const page = await activityApi.list(before ? { ...query, before } : query);
      if (turn !== latest.current) return;
      setItems(old => (before ? [...old, ...page.items] : page.items));
      setNext(page.next);
      setError("");
    } catch (e) { if (turn === latest.current) setError(e.message); }
    finally { if (turn === latest.current) setLoading(false); }
  }, [query]);

  useEffect(() => { load(); return () => { latest.current++; }; }, [load]);
  return { items, next, loading, error, more: () => load(next) };
}

// ── The log ──────────────────────────────────────────────────────────────

function Log({ choices, filters, setFilters, openSession }) {
  const [query, setQuery] = useState(() => activityQuery(filters));
  const [exporting, setExporting] = useState(false);
  const [problem, setProblem] = useState("");
  const { items, next, loading, error, more } = useActivity(query);

  // Text is typed letter by letter: wait for a pause before asking.
  const first = useRef(true);
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    const t = setTimeout(() => setQuery(activityQuery(filters)), 300);
    return () => clearTimeout(t);
  }, [filters]);

  const set = (name) => (e) => setFilters({ ...filters, [name]: e.target.value });
  const actions = choices.actions.filter(a => !filters.category || a.category === filters.category);

  const exportCsv = async () => {
    setExporting(true);
    setProblem("");
    try { await activityApi.export(activityQuery(filters)); }
    catch (e) { setProblem(e.message); }
    finally { setExporting(false); }
  };

  return (
    <>
      <ErrorLine text={error || problem}/>
      <div className="card">
        <div className="toolbar activity-filters">
          <div className="field">
            <Icons.Search size={14} className="icon"/>
            <input placeholder="Target, account, detail…" aria-label="Search" value={filters.q} onChange={set("q")}/>
          </div>
          <select className="form-input" aria-label="Period" value={filters.period} onChange={set("period")}>
            {PERIODS.map(([key, label]) => <option key={key} value={key}>{label}</option>)}
          </select>
          {filters.period === "custom" && (
            <>
              <input type="date" className="form-input" aria-label="From" value={filters.from} max={filters.to || undefined} onChange={set("from")}/>
              <input type="date" className="form-input" aria-label="To, included" value={filters.to} min={filters.from || undefined} onChange={set("to")}/>
            </>
          )}
          <select className="form-input" aria-label="User" value={filters.user} onChange={set("user")}>
            <option value="">Every user</option>
            {choices.users.map(u => <option key={u.email} value={u.email}>{u.email}{u.deleted ? " (deleted)" : ""}</option>)}
          </select>
          <select className="form-input" aria-label="Client" value={filters.client} onChange={set("client")}>
            <option value="">Every client</option>
            <option value="root">No client (Root, sign-in)</option>
            {choices.clients.map(c => <option key={c.id} value={c.id}>{c.name}{c.deleted ? " (deleted)" : ""}</option>)}
          </select>
          <select className="form-input" aria-label="Category" value={filters.category}
                  onChange={e => setFilters(withCategory(filters, e.target.value, choices.actions))}>
            <option value="">Every category</option>
            {Object.entries(CATEGORY_LABELS).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
          </select>
          <select className="form-input" aria-label="Action" value={filters.event} onChange={set("event")}>
            <option value="">Every action</option>
            {actions.map(a => <option key={a.event} value={a.event}>{a.label}</option>)}
          </select>
          <select className="form-input" aria-label="Outcome" value={filters.outcome} onChange={set("outcome")}>
            <option value="">Every outcome</option>
            <option value="success">Done</option>
            <option value="denied">Refused</option>
            <option value="failed">Failed</option>
          </select>
          <div className="field ip"><input placeholder="IP address" aria-label="IP address" value={filters.ip} onChange={set("ip")}/></div>
          <div className="right">
            {isFiltered(filters) && <button className="btn btn-ghost btn-sm" onClick={() => setFilters(NO_FILTERS)}>Clear</button>}
            <button className="btn btn-sm" onClick={() => setQuery(activityQuery(filters))} disabled={loading}>
              <Icons.Refresh size={12} className={loading ? "spin" : ""}/> Refresh
            </button>
            <button className="btn btn-sm" onClick={exportCsv} disabled={exporting} title="Every row the filters select, as CSV">
              <Icons.Download size={12}/> {exporting ? "Exporting…" : "Export CSV"}
            </button>
          </div>
        </div>
        <div className="card-body flush" style={{overflowX: "auto"}}>
          {items === null ? (
            <div className="empty">{error ? "The log could not be read." : "Loading…"}</div>
          ) : !items.length ? (
            <div className="empty"><div className="empty-title">Nothing recorded</div>
              <div className="empty-body">No activity matches these filters over this period.</div></div>
          ) : (
            <LogTable items={items} openSession={openSession}/>
          )}
          {next && <div className="activity-more"><button className="btn btn-sm" onClick={more} disabled={loading}>{loading ? "Loading…" : "Show older"}</button></div>}
        </div>
      </div>
    </>
  );
}

function LogTable({ items, openSession }) {
  return (
    <table className="tbl activity">
      <thead><tr><th>When</th><th>User</th><th>Client</th><th>Action</th><th>Outcome</th><th>From</th></tr></thead>
      <tbody>{items.map(item => <LogRow key={item.id} item={item} openSession={openSession}/>)}</tbody>
    </table>
  );
}

function LogRow({ item, openSession }) {
  const [open, setOpen] = useState(false);
  const outcome = itemStatus(item);
  const toggle = () => setOpen(o => !o);
  return (
    <>
      <tr className="clickable" onClick={toggle} tabIndex={0} aria-expanded={open}
          onKeyDown={e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } }}>
        <td className="num" style={{whiteSpace: "nowrap", fontSize: 12}}>{momentText(item.at)}</td>
        <td>{item.user || <span className="muted">not signed in</span>}</td>
        <td>{item.client?.name || <span className="muted">—</span>}</td>
        <td><What item={item}/></td>
        <td><span className={`status ${outcome.pill}`}>{outcome.label}</span></td>
        <td style={{fontSize: 12}}><span className="mono">{item.ip || "—"}</span>{item.location && <div className="muted">{item.location}</div>}</td>
      </tr>
      {open && (
        <tr className="activity-details"><td colSpan={6}>
          <Details item={item}/>
          {item.session_id && (
            <button className="btn btn-sm" style={{marginTop: 12}} onClick={() => openSession(item.session_id)}>
              <Icons.Clock size={12}/> Everything done in this session
            </button>
          )}
        </td></tr>
      )}
    </>
  );
}

/** The action, its object, and the main thing to know about it. */
function What({ item }) {
  const summary = summaryText(item);
  return (
    <>
      <span style={{color: "var(--text-0)", fontWeight: 500}}>{item.label}</span>
      {item.resource && <> <span className="activity-object">{item.resource}</span></>}
      {summary && <div className="muted" style={{fontSize: 12, marginTop: 2, overflowWrap: "anywhere"}}>{summary}</div>}
    </>
  );
}

function Details({ item }) {
  const object = [item.resource_type.replaceAll("_", " "), item.resource_id && `#${item.resource_id}`].filter(Boolean).join(" ");
  return (
    <dl className="activity-dl">
      {detailLines(item.details).map(({ label, text, from, to }, i) => (
        <React.Fragment key={i}>
          <dt>{label}</dt>
          <dd>{text ?? <><span className="muted">{from}</span> → {to}</>}</dd>
        </React.Fragment>
      ))}
      {object && <><dt>Object</dt><dd>{object}</dd></>}
      {item.user_agent && <><dt>Browser</dt><dd title={item.user_agent}>{browserName(item.user_agent)}</dd></>}
      <dt>Request</dt><dd className="mono">{item.request}{item.status_code ? ` → ${item.status_code}` : ""}</dd>
    </dl>
  );
}

// ── Sessions ─────────────────────────────────────────────────────────────

function Sessions({ openSession }) {
  const [all, setAll] = useState(false);
  const [sessions, setSessions] = useState(null);
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");

  const refresh = useCallback(async () => {
    try { setSessions(await accessApi.sessions({ active: !all })); setError(""); }
    catch (e) { setError(e.message); }
  }, [all]);

  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 30000);
    return () => clearInterval(t);
  }, [refresh]);

  const shown = filterSessions(sessions || [], query);
  return (
    <>
      <ErrorLine text={error}/>
      <div className="card">
        <div className="toolbar">
          <div className="tabs">
            <button className={`tab ${!all ? "active" : ""}`} onClick={() => setAll(false)}>Open now</button>
            <button className={`tab ${all ? "active" : ""}`} onClick={() => setAll(true)}>All</button>
          </div>
          <div className="right">
            <div className="field">
              <Icons.Search size={14} className="icon"/>
              <input placeholder="Account, IP address, place…" aria-label="Search sessions" value={query} onChange={e => setQuery(e.target.value)}/>
            </div>
          </div>
        </div>
        <div className="card-body flush" style={{overflowX: "auto"}}>
          {sessions === null ? (
            <div className="empty">{error ? "The sessions could not be read." : "Loading…"}</div>
          ) : !shown.length ? (
            <div className="empty"><div className="empty-body" style={{margin: "0 auto"}}>No session matches.</div></div>
          ) : (
            <table className="tbl">
              <thead><tr><th>User</th><th>From</th><th>Browser</th><th>Signed in</th><th>Last activity</th><th>Status</th><th/></tr></thead>
              <tbody>
                {shown.map(s => (
                  <tr key={s.id} className="clickable" onClick={() => openSession(s.id)}>
                    <td style={{color: "var(--text-0)", fontWeight: 500}}>{s.email}</td>
                    <td style={{fontSize: 12}}><span className="mono">{s.ip || "—"}</span>{s.location && <div className="muted">{s.location}</div>}</td>
                    <td title={s.user_agent}>{browserName(s.user_agent)}</td>
                    <td className="num" style={{fontSize: 12, whiteSpace: "nowrap"}}>{momentText(s.started_at)}</td>
                    <td className="muted" style={{whiteSpace: "nowrap"}}>{seenText(s.last_seen_at)}</td>
                    <td><SessionPill session={s}/></td>
                    <td style={{textAlign: "right"}}><EndButton session={s} onEnded={refresh}/></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </>
  );
}

function SessionPill({ session }) {
  const { label, pill } = sessionStatus(session);
  return <span className={`status ${pill}`} style={{whiteSpace: "nowrap"}}>{label}</span>;
}

/** Ends the session: the person is asked to sign in again at their next
 * request. Not offered on one's own, which "Sign out" ends. */
function EndButton({ session, onEnded }) {
  const [ending, setEnding] = useState(false);
  if (!session.active || session.current) return null;
  const end = async (e) => {
    e.stopPropagation();
    if (!confirm(`Sign ${session.email} out of ${browserName(session.user_agent)}? They can sign in again with their password.`)) return;
    setEnding(true);
    try { await accessApi.endSession(session.id); await onEnded(); }
    catch (err) { alert(err.message); }
    finally { setEnding(false); }
  };
  return <button className="btn btn-danger btn-sm" onClick={end} disabled={ending}><Icons.LogOut size={12}/> {ending ? "Signing out…" : "Sign out"}</button>;
}

// ── Alerts ───────────────────────────────────────────────────────────────

const ALERTS = { category: "alert" };

function Alerts({ openSession }) {
  const { items, next, loading, error, more } = useActivity(ALERTS);
  const [channels, setChannels] = useState(null);
  const [problem, setProblem] = useState("");
  const [editing, setEditing] = useState(null);
  const refresh = useCallback(() => activityApi.channels().then(setChannels).catch(e => setProblem(e.message)), []);
  useEffect(() => { refresh(); }, [refresh]);

  return (
    <>
      <ErrorLine text={error || problem}/>
      <div className="card" style={{marginBottom: 18}}>
        <div className="card-head">
          <span className="card-title">Sent to</span>
          <span className="card-sub">{channels && !channels.some(c => c.enabled) ? "nowhere yet: alerts only show below" : "the MSP's own channels, apart from the clients' integrations"}</span>
        </div>
        <div className="card-body flush">
          {channels === null ? <div className="empty">{problem ? "The channels could not be read." : "Loading…"}</div> : (
            <table className="tbl"><tbody>
              {channels.map(c => <ChannelRow key={c.provider} channel={c} refresh={refresh} edit={() => setEditing(c)}/>)}
            </tbody></table>
          )}
        </div>
      </div>
      <div className="card">
        <div className="card-head">
          <span className="card-title">Alerts raised</span>
          <span className="card-sub">5 refused sign-ins within 15 minutes, or a super admin at an address never seen for their account</span>
        </div>
        <div className="card-body flush" style={{overflowX: "auto"}}>
          {items === null ? <div className="empty">{error ? "The alerts could not be read." : "Loading…"}</div>
            : !items.length ? <div className="empty"><div className="empty-title">No alert</div><div className="empty-body">Nothing suspicious in the sign-ins so far.</div></div>
            : <LogTable items={items} openSession={openSession}/>}
          {next && <div className="activity-more"><button className="btn btn-sm" onClick={more} disabled={loading}>{loading ? "Loading…" : "Show older"}</button></div>}
        </div>
      </div>
      {editing && <ChannelModal channel={editing} close={() => setEditing(null)} onSaved={() => { setEditing(null); refresh(); }}/>}
    </>
  );
}

function ChannelRow({ channel, refresh, edit }) {
  const { name } = ALERT_CHANNELS[channel.provider];
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null); // {ok, text}
  const run = async (action, done) => {
    setBusy(true);
    setResult(null);
    try { await action(); setResult(done ? { ok: true, text: done } : null); }
    catch (e) { setResult({ ok: false, text: e.message }); }
    finally { setBusy(false); }
  };
  const remove = () => confirm(`Remove ${name}? Its address and secrets are deleted.`)
    && run(async () => { await activityApi.removeChannel(channel.provider); await refresh(); });
  return (
    <tr>
      <td style={{color: "var(--text-0)", fontWeight: 500, width: 190}}>{name}</td>
      <td style={{width: 130}}>
        <span className={`status ${channel.enabled ? "done" : "queued"}`}>{channel.enabled ? "on" : channel.configured ? "off" : "not set"}</span>
      </td>
      <td style={{fontSize: 12.5}}>
        {result ? <span role="status" style={{color: result.ok ? "var(--ok)" : "var(--err)"}}>{result.text}</span>
          : <span className="muted">{channel.config.to_email || ""}</span>}
      </td>
      <td style={{textAlign: "right", whiteSpace: "nowrap"}}>
        {channel.configured && <button className="btn btn-ghost btn-sm" disabled={busy} onClick={() => run(() => activityApi.testChannel(channel.provider), "Test message sent")}>{busy ? "Working…" : "Send a test"}</button>}
        {channel.configured && <button className="btn btn-ghost btn-sm" disabled={busy} onClick={remove}>Remove</button>}
        <button className="btn btn-sm" style={{marginLeft: 6}} disabled={busy} onClick={edit}>{channel.configured ? "Edit" : "Set up"}</button>
      </td>
    </tr>
  );
}

function ChannelModal({ channel, close, onSaved }) {
  const { name, fields, secrets } = ALERT_CHANNELS[channel.provider];
  const [enabled, setEnabled] = useState(channel.enabled || !channel.configured);
  const [values, setValues] = useState(channel.config);
  const set = (field) => (e) => setValues({ ...values, [field]: e.target.value });
  const { submit, submitting, error } = useSubmit(
    () => activityApi.saveChannel(channel.provider, { enabled, config: channelConfig(channel.provider, values) }), onSaved);
  return (
    <Modal title={`Alerts by ${name}`} close={close} onSubmit={submit} submitting={submitting} error={error} submitLabel="Save">
      {fields.map(([field, label, placeholder]) => (
        <label key={field}><span className="form-label">{label}</span>
          <input className="form-input" value={values[field] ?? ""} placeholder={placeholder} onChange={set(field)}/></label>
      ))}
      {secrets.map(([field, label]) => (
        <label key={field}><span className="form-label">{label}</span>
          <input className="form-input" type="password" autoComplete="new-password" value={values[field] ?? ""} onChange={set(field)}
                 placeholder={channel.secrets_set.includes(field) ? "•••••••• (type to replace)" : ""}/></label>
      ))}
      <label style={{display: "flex", gap: 8, alignItems: "center", fontSize: 13}}>
        <input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)}/> Send alerts here
      </label>
    </Modal>
  );
}

/** One session from sign-in to its end, with everything done in it. */
function SessionDrawer({ id, close, showUser }) {
  const [session, setSession] = useState(null);
  const [missing, setMissing] = useState("");
  const [query, setQuery] = useState(() => ({ session_id: id }));
  const { items, next, loading, error, more } = useActivity(query);

  const refresh = useCallback(() => accessApi.session(id).then(setSession).catch(e => setMissing(e.message)), [id]);
  useEffect(() => { refresh(); }, [refresh]);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") close(); };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [close]);

  return (
    <>
      <div className="drawer-backdrop" onClick={close}/>
      <div className="drawer" role="dialog" aria-label="Session">
        <div className="drawer-head">
          <Icons.Clock size={16}/>
          <span style={{fontSize: 14, fontWeight: 600, color: "var(--text-0)"}}>{session ? `Session of ${session.email}` : "Session"}</span>
          <button className="btn btn-ghost btn-icon btn-sm" onClick={close} style={{marginLeft: "auto"}} aria-label="Close"><Icons.X size={14}/></button>
        </div>
        <div className="drawer-body">
          <ErrorLine text={missing || error}/>
          {session && (
            <>
              <dl className="activity-dl">
                <dt>Status</dt><dd><SessionPill session={session}/></dd>
                <dt>From</dt><dd><span className="mono">{session.ip || "—"}</span>{session.location ? ` · ${session.location}` : ""}</dd>
                <dt>Browser</dt><dd title={session.user_agent}>{browserName(session.user_agent)}</dd>
                <dt>Signed in</dt><dd>{momentText(session.started_at)}</dd>
                <dt>{session.ended_at ? "Ended" : "Last activity"}</dt>
                <dd>{momentText(session.ended_at || session.last_seen_at)} <span className="muted">({sessionLength(session)})</span></dd>
              </dl>
              <div style={{display: "flex", gap: 8, margin: "16px 0 22px"}}>
                <button className="btn btn-sm" onClick={() => showUser(session.email)}><Icons.User size={12}/> All activity of this account</button>
                <EndButton session={session} onEnded={() => { setQuery({ session_id: id }); return refresh(); }}/>
              </div>
            </>
          )}
          <div className="card-title" style={{marginBottom: 12}}>Latest first</div>
          {items === null ? <div className="muted">{error ? "" : "Loading…"}</div>
            : !items.length ? <div className="muted" style={{fontSize: 13}}>Nothing recorded in this session.</div>
            : <ol className="activity-timeline">{items.map(item => <TimelineStep key={item.id} item={item}/>)}</ol>}
          {next && <button className="btn btn-sm" onClick={more} disabled={loading}>{loading ? "Loading…" : "Show older"}</button>}
        </div>
      </div>
    </>
  );
}

function TimelineStep({ item }) {
  const outcome = itemStatus(item);
  return (
    <li className={outcome.pill}>
      <div className="num">{momentText(item.at)}{item.client && <> · {item.client.name}</>}{outcome.pill !== "done" && <> · <span style={{color: "var(--err)"}}>{outcome.label}</span></>}</div>
      <What item={item}/>
    </li>
  );
}
