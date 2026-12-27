// A target that is a network device (firewall, switch…): its settings, the
// connection test run by the client's probe, and its approved SSH key.
// Data: /assets/{id}/device and /assets/devices/{id} (routes_network_devices).
import React, { useState, useEffect, useCallback } from "react";
import { Icons } from "./icons.jsx";
import { networkDevicesApi, credentialsApi, canEdit, isAdmin } from "../api.js";
import { READ_EVERY, changesSummary, checksByStatus, checkSummary, configurationSize, deviceBody, gapsText, gradeTone, identityLines, isTesting, keyToApprove, nextReadText, pastVersions, sshCredentials, withPrevious, accessHelp, certificateHex, changeForm, keyName } from "./networkDevicesModel.js";

const TONE = { ok: "var(--ok)", warn: "var(--warn, #e8a03c)", err: "var(--err)", wait: "var(--brand)", idle: "var(--text-3)" };
const TONE_ICON = { ok: Icons.Check, warn: Icons.Key, err: Icons.AlertTriangle, wait: Icons.Refresh, idle: Icons.Info };

/** The device of a target, followed while a test runs. */
export function useNetworkDevice(assetId, target) {
  const [state, setState] = useState({ device: null, vendors: [], kinds: [], loaded: false });
  const setDevice = useCallback((device) => setState(s => ({ ...s, device })), []);
  const knownId = state.device?.id;
  // After a scan: it is what gives the score.
  const reload = useCallback(() => {
    if (knownId) networkDevicesApi.get(knownId).then(d => setState(s => (s.device?.id === d.id ? { ...s, device: d } : s))).catch(() => {});
  }, [knownId]);

  useEffect(() => {
    let current = true;
    setState(s => ({ ...s, device: null, loaded: false }));
    networkDevicesApi.read(assetId, target)
      .then(r => { if (current) setState({ ...r, loaded: true }); })
      .catch(() => {});  // the page itself says when the folder cannot be read
    return () => { current = false; };
  }, [assetId, target]);

  const testing = isTesting(state.device);
  const id = state.device?.id;
  useEffect(() => {
    if (!testing) return;
    let current = true;
    const t = setInterval(() => networkDevicesApi.get(id).then(d => { if (current) setDevice(d); }).catch(() => {}), 2000);
    return () => { current = false; clearInterval(t); };
  }, [testing, id, setDevice]);

  return { ...state, setDevice, reload };
}

export function NetworkDeviceCard({ device, setDevice, edit }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const summary = checkSummary(device);
  const Icon = TONE_ICON[summary.tone];
  const testing = isTesting(device);
  const waitsItsTurn = device.check?.status === "queued" && device.check.unattended;
  const toApprove = keyToApprove(device);
  const changed = device.check?.outcome === "host_key_changed";

  const run = async (action) => {
    setBusy(true);
    setError("");
    try { await action(); }
    catch (e) { setError(e.message); }
    setBusy(false);
  };
  const test = () => run(async () => setDevice(await networkDevicesApi.test(device.id)));
  const approve = () => run(async () => {
    setDevice(await networkDevicesApi.approveKey(device.id, toApprove.fingerprint));
    setDevice(await networkDevicesApi.test(device.id));
  });

  return (
    <div className="card" style={{marginBottom: 16}}>
      <div className="card-head">
        <div>
          <div className="card-title">Network device</div>
          <div className="card-sub">{device.vendor_label} · {device.kind_label} · {device.api ? "API, port" : "SSH port"} {device.ssh_port}</div>
        </div>
        {canEdit() && (
          <div style={{display: "flex", gap: 8}}>
            <button className="btn btn-sm" onClick={edit} disabled={busy || testing}><Icons.Edit size={12}/> Settings</button>
            <button className="btn btn-sm btn-primary" onClick={test} disabled={busy || (testing && !waitsItsTurn) || !device.credential}
                    title={device.credential ? undefined : "Choose a credential in Settings first"}>
              <Icons.Play size={12}/> {device.host_key ? "Read device" : "Test connection"}
            </button>
          </div>
        )}
      </div>
      <div className="card-body" style={{display: "grid", gridTemplateColumns: "1fr 1fr", gap: 24, fontSize: 12.5}}>
        <div style={{display: "flex", gap: 10, alignItems: "flex-start"}} aria-live="polite">
          <Icon size={16} color={TONE[summary.tone]} className={testing ? "spin" : undefined} style={{flexShrink: 0, marginTop: 1}}/>
          <div style={{minWidth: 0}}>
            <div style={{fontWeight: 600, fontSize: 13, color: "var(--text-0)"}}>{summary.title}</div>
            {!testing && device.check?.detail && <div style={{color: "var(--text-1)", marginTop: 4}}>{device.check.detail}</div>}
            {!testing && device.check?.configuration_problem && (
              <div style={{color: "var(--warn)", marginTop: 4}}><Icons.AlertTriangle size={12}/> {device.check.configuration_problem}</div>
            )}
            {summary.help && <div style={{color: "var(--text-2)", marginTop: 4, lineHeight: 1.5}}>{summary.help}</div>}
            {toApprove && (
              <div style={{marginTop: 10}}>
                {changed && device.host_key && <Fingerprint label="Approved until now" hostKey={device.host_key}/>}
                <Fingerprint label={changed ? "Shown now" : "Shown by the device"} hostKey={toApprove}/>
                {canEdit() && (
                  <button className={`btn btn-sm ${changed ? "" : "btn-primary"}`} style={{marginTop: 6}} onClick={approve} disabled={busy}>
                    <Icons.Key size={12}/> {summary.approve}
                  </button>
                )}
              </div>
            )}
            {error && <div style={{color: "var(--err)", marginTop: 8}}><Icons.AlertTriangle size={12}/> {error}</div>}
          </div>
        </div>
        <div style={{display: "flex", flexDirection: "column", gap: 8, minWidth: 0}}>
          <Line label="Credential">{device.credential
            ? <>{device.credential.name} <span className="mono muted">({device.credential.username})</span></>
            : <span style={{color: "var(--err)"}}>None chosen</span>}</Line>
          <Line label="Last connection">{device.last_connected_at ? new Date(device.last_connected_at).toLocaleString() : "Never"}</Line>
          {device.read_every_days && <Line label="Next reading">
            {nextReadText({ ...device, has_credential: !!device.credential, key_approved: !!device.host_key })}
            <span className="muted"> · {READ_EVERY.find(o => o.days === device.read_every_days)?.label.toLowerCase()}</span></Line>}
          {device.read_configuration && <Line label="Configuration">{device.configuration_score
            ? <><Grade value={device.configuration_score.grade}/> {device.configuration_score.score}/100 · {gapsText(device.configuration_score)}</>
            : "No score yet"}</Line>}
          <Line label={`Approved ${keyName(device)}`}>{device.host_key
            ? <span className="mono" style={{wordBreak: "break-all"}}>{certificateHex(device.host_key) || `${device.host_key.type} ${device.host_key.fingerprint}`}</span>
            : "None yet"}</Line>
        </div>
      </div>
      {device.identity && <Identity identity={device.identity}/>}
      <PastVersions versions={pastVersions(device)}/>
      {isAdmin() && <Configurations device={device}/>}
    </div>
  );
}

export function Grade({ value }) {
  return (
    <span className="mono" style={{
      display: "inline-block", minWidth: 20, textAlign: "center", padding: "1px 5px", borderRadius: 4, fontWeight: 700,
      color: TONE[gradeTone(value)], border: `1px solid ${TONE[gradeTone(value)]}`,
    }}>{value}</span>
  );
}

/** The configurations kept, for administrators. */
function Configurations({ device }) {
  const [kept, setKept] = useState([]);
  const [error, setError] = useState("");
  const [open, setOpen] = useState(null);  // { configuration, view: "diagnosis" | "changes" | "text" }
  const readAt = device.identity?.read_at;
  const scored = device.configuration_score?.score;

  useEffect(() => {
    let current = true;
    networkDevicesApi.configurations(device.id)
      .then(c => { if (current) { setKept(withPrevious(c)); setError(""); } })
      .catch(e => { if (current) setError(e.message); });
    return () => { current = false; };
  }, [device.id, readAt, scored]);

  if (!device.read_configuration && !kept.length) return null;
  const when = (iso) => new Date(iso).toLocaleString();
  return (
    <div style={{borderTop: "1px solid var(--line)", padding: "14px 18px", fontSize: 12.5}}>
      <div style={{color: "var(--text-3)", fontSize: 11.5, marginBottom: 6}}>
        Configurations{!device.read_configuration && " (no longer read: turned off in Settings)"}
      </div>
      {error && <div style={{color: "var(--err)"}}><Icons.AlertTriangle size={12}/> {error}</div>}
      {!kept.length && !error && <div style={{color: "var(--text-2)"}}>None yet: read the device to get the first one.</div>}
      {kept.map((c, i) => (
        <div key={c.id} style={{display: "flex", gap: 14, flexWrap: "wrap", alignItems: "center", padding: "3px 0"}}>
          <span style={{color: "var(--text-1)", minWidth: 150}}>{when(c.first_read_at)}</span>
          <span style={{color: "var(--text-3)", flex: 1}}>
            {configurationSize(c)}{c.last_read_at !== c.first_read_at && `, unchanged on ${when(c.last_read_at)}`}
          </span>
          {c.grade && <Grade value={c.grade}/>}
          {c.previous && <button className="btn btn-sm" onClick={() => setOpen({ configuration: c, view: "changes" })}>What changed</button>}
          <button className="btn btn-sm" onClick={() => setOpen({ configuration: c, view: "diagnosis" })}>Diagnosis</button>
          <button className="btn btn-sm" onClick={() => setOpen({ configuration: c, view: "text" })}>{i === 0 ? "View current" : "View"}</button>
        </div>
      ))}
      {open && <ConfigurationModal deviceId={device.id} {...open} close={() => setOpen(null)}/>}
    </div>
  );
}

const VIEWS = {
  text: { title: "Configuration", load: (id, c) => networkDevicesApi.configuration(id, c.id) },
  changes: { title: "What changed", load: (id, c) => networkDevicesApi.configurationChanges(id, c.id, c.previous) },
  diagnosis: { title: "Diagnosis", load: (id, c) => networkDevicesApi.configurationAssessment(id, c.id) },
};

function ConfigurationModal({ deviceId, configuration, view, close }) {
  const [content, setContent] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let current = true;
    VIEWS[view].load(deviceId, configuration).then(c => { if (current) setContent(c); }).catch(e => { if (current) setError(e.message); });
    return () => { current = false; };
  }, [deviceId, configuration, view]);
  useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") close(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [close]);

  const code = {margin: 0, fontSize: 12, lineHeight: 1.55, whiteSpace: "pre-wrap", overflowWrap: "anywhere"};
  return (
    <>
      <div className="drawer-backdrop" onClick={close}/>
      <div className="modal" role="dialog" aria-modal="true" aria-label={VIEWS[view].title}
           style={{width: "min(1000px, 94vw)", maxWidth: "none", maxHeight: "88vh", display: "flex", flexDirection: "column"}}>
        <div className="drawer-head">
          <Icons.Server size={16} color="var(--brand)"/>
          <span style={{fontSize: 14, fontWeight: 600, color: "var(--text-0)"}}>{VIEWS[view].title}</span>
          <span className="muted" style={{fontSize: 12}}>read on {new Date(configuration.first_read_at).toLocaleString()}</span>
          <button className="btn btn-ghost btn-icon btn-sm" onClick={close} aria-label="Close" style={{marginLeft: "auto"}}><Icons.X size={14}/></button>
        </div>
        <div style={{padding: "14px 20px", overflow: "auto", minHeight: 0}}>
          {error && <div style={{color: "var(--err)", fontSize: 12.5}}><Icons.AlertTriangle size={12}/> {error}</div>}
          {!content && !error && <div className="muted">Loading…</div>}
          {content && view === "diagnosis" && <Diagnosis assessment={content}/>}
          {content && view === "text" && <pre className="mono" style={{...code, color: "var(--text-1)"}}>{content.text}</pre>}
          {content && view === "changes" && <>
            <div style={{fontSize: 12.5, color: "var(--text-1)", marginBottom: 10}}>
              {changesSummary(content)}. A secret that changed does not show: only its place is kept.
            </div>
            {content.hunks.map((h, i) => (
              <div key={i} style={{border: "1px solid var(--line)", borderRadius: 6, marginBottom: 12, overflow: "hidden"}}>
                <div className="mono" style={{padding: "5px 10px", fontSize: 11.5, color: "var(--text-2)", borderBottom: "1px solid var(--line)"}}>
                  Line {h.after_line}{h.within.length > 0 && ` · ${h.within.join(" › ")}`}
                </div>
                <pre className="mono" style={code}>
                  {h.lines.map((l, n) => (
                    <div key={n} style={{padding: "0 10px", ...LINE_STYLE[l.change]}}>{l.change} {l.text}</div>
                  ))}
                </pre>
              </div>
            ))}
            {content.truncated && <div className="muted" style={{fontSize: 12.5}}>Too many differences to show them all.</div>}
          </>}
        </div>
      </div>
    </>
  );
}

const SEVERITY_COLOR = { critical: "var(--err)", high: "var(--err)", medium: "var(--warn)", low: "var(--text-2)" };

function Diagnosis({ assessment }) {
  const { failed, unknown, passed } = checksByStatus(assessment);
  const heading = {fontSize: 12.5, fontWeight: 600, color: "var(--text-0)", margin: "18px 0 8px"};
  return (
    <div style={{fontSize: 12.5}}>
      <div style={{display: "flex", gap: 10, alignItems: "center", color: "var(--text-1)"}}>
        {assessment.grade
          ? <><Grade value={assessment.grade}/> {assessment.score}/100</>
          : "No score: too few points could be checked."}
        <span className="muted">The score is about the configuration only. Known vulnerabilities of the version are in the findings.</span>
      </div>
      <div style={heading}>To fix ({failed.length})</div>
      {!failed.length && <div className="muted">Nothing among what is checked.</div>}
      {failed.map(c => (
        <details key={c.id} style={{border: "1px solid var(--line)", borderRadius: 6, marginBottom: 8, padding: "8px 12px"}}>
          <summary style={{cursor: "pointer", color: "var(--text-0)"}}>
            <span style={{color: SEVERITY_COLOR[c.severity], display: "inline-block", minWidth: 62}}>{c.severity}</span>
            {c.gap}
            {c.places.length > 0 && <span className="muted"> · {c.places.length === 1 ? c.places[0] : `${c.places.length} places`}</span>}
          </summary>
          <div style={{color: "var(--text-1)", margin: "8px 0", lineHeight: 1.5}}>{c.why}</div>
          {c.places.length > 1 && (
            <div className="mono" style={{color: "var(--text-1)", maxHeight: 160, overflow: "auto", marginBottom: 8}}>
              {c.places.map(p => <div key={p}>{p}</div>)}
            </div>
          )}
          <pre className="mono" style={{margin: 0, padding: "8px 10px", background: "var(--surface-2)", borderRadius: 4, whiteSpace: "pre-wrap", fontSize: 12}}>{c.fix}</pre>
        </details>
      ))}
      {unknown.length > 0 && <>
        <div style={heading}>Not checked ({unknown.length})</div>
        {unknown.map(c => <div key={c.id} style={{padding: "2px 0", color: "var(--text-1)"}}>{c.name} <span className="muted">· {c.reason}</span></div>)}
      </>}
      <div style={heading}>In order ({passed.length})</div>
      {passed.map(c => <div key={c.id} style={{padding: "2px 0", color: "var(--text-1)"}}><Icons.Check size={12} color="var(--ok)"/> {c.name}</div>)}
    </div>
  );
}

const LINE_STYLE = {
  "+": { color: "var(--ok)", background: "color-mix(in srgb, var(--ok) 10%, transparent)" },
  "-": { color: "var(--err)", background: "color-mix(in srgb, var(--err) 10%, transparent)" },
  " ": { color: "var(--text-2)" },
};

function Identity({ identity }) {
  return (
    <div style={{borderTop: "1px solid var(--line)", padding: "14px 18px", fontSize: 12.5}}>
      <div style={{display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: "12px 24px"}}>
        {identityLines(identity).map(([label, value]) => (
          <div key={label} style={{minWidth: 0}}>
            <div style={{color: "var(--text-3)", fontSize: 11.5}}>{label}</div>
            <div style={{color: value ? "var(--text-0)" : "var(--text-3)", fontWeight: label === "Version" ? 600 : undefined, overflowWrap: "anywhere"}}>
              {value || "Not read"}
            </div>
          </div>
        ))}
      </div>
      <div style={{color: "var(--text-3)", marginTop: 10}}>Read on {new Date(identity.read_at).toLocaleString()}</div>
      {identity.other_vendor && (
        <div style={{color: "var(--warn)", marginTop: 6}}>
          <Icons.AlertTriangle size={12}/> This is a {identity.other_vendor} device: correct the vendor in Settings.
        </div>
      )}
    </div>
  );
}

function PastVersions({ versions }) {
  if (!versions.length) return null;
  const day = (iso) => new Date(iso).toLocaleDateString();
  return (
    <div style={{borderTop: "1px solid var(--line)", padding: "14px 18px", fontSize: 12.5}}>
      <div style={{color: "var(--text-3)", fontSize: 11.5, marginBottom: 6}}>Previous versions</div>
      {versions.map((v, i) => (
        <div key={i} style={{display: "flex", gap: 14, flexWrap: "wrap", padding: "2px 0"}}>
          <span style={{color: "var(--text-1)"}}>{v.label}</span>
          <span style={{color: "var(--text-3)"}}>{day(v.from) === day(v.to) ? `read on ${day(v.to)}` : `read from ${day(v.from)} to ${day(v.to)}`}</span>
          {v.serial && <span className="mono" style={{color: "var(--text-3)"}}>{v.serial}</span>}
        </div>
      ))}
    </div>
  );
}

function Line({ label, children }) {
  return (
    <div style={{display: "grid", gridTemplateColumns: "130px 1fr", gap: 10}}>
      <span style={{color: "var(--text-3)"}}>{label}</span><span style={{color: "var(--text-1)", minWidth: 0}}>{children}</span>
    </div>
  );
}

function Fingerprint({ label, hostKey }) {
  return (
    <div style={{marginBottom: 6}}>
      <div style={{color: "var(--text-3)", fontSize: 11.5}}>{label}</div>
      <div className="mono" style={{color: "var(--text-0)", wordBreak: "break-all"}}>{certificateHex(hostKey) || `${hostKey.type} ${hostKey.fingerprint}`}</div>
    </div>
  );
}

export function NetworkDeviceModal({ assetId, target, device, vendors, kinds, close, onSaved }) {
  const [form, setForm] = useState({
    vendor: device?.vendor || vendors[0]?.id || "", kind: device?.kind || kinds[0]?.id || "",
    ssh_port: device?.ssh_port ?? 22, credential_id: device?.credential?.id ?? "",
    read_configuration: device?.read_configuration ?? false, read_every_days: device?.read_every_days ?? 0,
  });
  const [credentials, setCredentials] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const update = (k, v) => setForm(f => changeForm(f, k, v));

  useEffect(() => {
    credentialsApi.list().then(c => setCredentials(sshCredentials(c))).catch(e => { setCredentials([]); setError(e.message); });
  }, []);

  const run = async (action) => {
    setBusy(true);
    setError("");
    try { onSaved(await action()); }
    catch (e) { setError(e.message); setBusy(false); }
  };
  const submit = (e) => {
    e.preventDefault();
    run(async () => networkDevicesApi.save(assetId, deviceBody(target, form, isAdmin())));
  };
  const remove = () => {
    if (window.confirm("Remove the network device settings of this target? Its versions and configurations are deleted; the target and its scans stay.")) {
      run(async () => { await networkDevicesApi.remove(device.id); return null; });
    }
  };

  return (
    <>
      <div className="drawer-backdrop" onClick={close}/>
      <div className="modal" style={{maxWidth: 480}}>
        <div className="drawer-head">
          <Icons.Server size={16} color="var(--brand)"/>
          <span style={{fontSize: 14, fontWeight: 600, color: "var(--text-0)"}}>Network device</span>
          <span className="mono muted" style={{fontSize: 12}}>{target}</span>
          <button className="btn btn-ghost btn-icon btn-sm" onClick={close} aria-label="Close" style={{marginLeft: "auto"}}><Icons.X size={14}/></button>
        </div>
        <form onSubmit={submit} style={{padding: "20px 24px", display: "flex", flexDirection: "column", gap: 14}}>
          <div style={{display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12}}>
            <Choice id="nd-vendor" label="Vendor" value={form.vendor} options={vendors} onChange={v => update("vendor", v)}/>
            <Choice id="nd-kind" label="Type" value={form.kind} options={kinds} onChange={v => update("kind", v)}/>
          </div>
          <div style={{display: "grid", gridTemplateColumns: "2fr 1fr", gap: 12}}>
            <div>
              <label className="form-label" htmlFor="nd-credential">Credential</label>
              <select id="nd-credential" className="form-input" value={form.credential_id} disabled={!credentials}
                      onChange={e => update("credential_id", e.target.value)}>
                <option value="">{credentials ? "Choose later" : "Loading…"}</option>
                {(credentials || []).map(c => <option key={c.id} value={c.id}>{c.name} ({c.username})</option>)}
              </select>
            </div>
            <div>
              <label className="form-label" htmlFor="nd-port">Port</label>
              <input id="nd-port" className="form-input mono" inputMode="numeric" value={form.ssh_port} onChange={e => update("ssh_port", e.target.value)}/>
            </div>
          </div>
          <div className="form-help">
            {accessHelp(form)}
          </div>
          <div>
            <Choice id="nd-schedule" label="Read automatically" value={form.read_every_days}
                    options={READ_EVERY.map(o => ({ id: o.days, label: o.label }))} onChange={v => update("read_every_days", v)}/>
            <div className="form-help">Starts once the device's SSH key or certificate is approved. A reading that fails is tried again the next day.</div>
          </div>
          <div>
            <label style={{display: "flex", gap: 8, alignItems: "center", fontSize: 13, color: "var(--text-0)"}}>
              <input id="nd-configuration" type="checkbox" checked={form.read_configuration} disabled={!isAdmin()}
                     onChange={e => update("read_configuration", e.target.checked)}/>
              Also read the configuration
            </label>
            <div className="form-help">
              It is checked for gaps and scored from A to F. The probe hides passwords and keys before sending it. The
              last 10 are kept encrypted, for administrators only, and are never given to the AI.{!isAdmin() && " An administrator chooses this."}
            </div>
          </div>
          {error && <div style={{color: "var(--err)", fontSize: 12.5}}><Icons.AlertTriangle size={12}/> {error}</div>}
          <div style={{display: "flex", gap: 8, justifyContent: "flex-end", marginTop: 6}}>
            {device && <button type="button" className="btn" onClick={remove} disabled={busy} style={{marginRight: "auto"}}><Icons.Trash size={12}/> Remove</button>}
            <button type="button" className="btn" onClick={close} disabled={busy}>Cancel</button>
            <button type="submit" className="btn btn-primary" disabled={busy || !credentials}><Icons.Check size={12}/> Save</button>
          </div>
        </form>
      </div>
    </>
  );
}

function Choice({ id, label, value, options, onChange }) {
  return (
    <div>
      <label className="form-label" htmlFor={id}>{label}</label>
      <select id={id} className="form-input" value={value} onChange={e => onChange(e.target.value)}>
        {options.map(o => <option key={o.id} value={o.id}>{o.label}</option>)}
      </select>
    </div>
  );
}
