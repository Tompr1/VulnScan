// A target that is a network device (firewall, switch…): its settings, the
// connection test run by the client's probe, and its approved SSH key.
// Data: /assets/{id}/device and /assets/devices/{id} (routes_network_devices).
import React, { useState, useEffect, useCallback } from "react";
import { Icons } from "./icons.jsx";
import { networkDevicesApi, credentialsApi, canEdit } from "../api.js";
import { checkSummary, deviceBody, identityLines, isTesting, keyToApprove, pastVersions, sshCredentials } from "./networkDevicesModel.js";

const TONE = { ok: "var(--ok)", warn: "var(--warn, #e8a03c)", err: "var(--err)", wait: "var(--brand)", idle: "var(--text-3)" };
const TONE_ICON = { ok: Icons.Check, warn: Icons.Key, err: Icons.AlertTriangle, wait: Icons.Refresh, idle: Icons.Info };

/** The device of a target, followed while a test runs. */
export function useNetworkDevice(assetId, target) {
  const [state, setState] = useState({ device: null, vendors: [], kinds: [], loaded: false });
  const setDevice = useCallback((device) => setState(s => ({ ...s, device })), []);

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

  return { ...state, setDevice };
}

export function NetworkDeviceCard({ device, setDevice, edit }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const summary = checkSummary(device);
  const Icon = TONE_ICON[summary.tone];
  const testing = isTesting(device);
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
          <div className="card-sub">{device.vendor_label} · {device.kind_label} · SSH port {device.ssh_port}</div>
        </div>
        {canEdit() && (
          <div style={{display: "flex", gap: 8}}>
            <button className="btn btn-sm" onClick={edit} disabled={busy || testing}><Icons.Edit size={12}/> Settings</button>
            <button className="btn btn-sm btn-primary" onClick={test} disabled={busy || testing || !device.credential}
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
          <Line label="Approved SSH key">{device.host_key
            ? <span className="mono" style={{wordBreak: "break-all"}}>{device.host_key.type} {device.host_key.fingerprint}</span>
            : "None yet"}</Line>
        </div>
      </div>
      {device.identity && <Identity identity={device.identity}/>}
      <PastVersions versions={pastVersions(device)}/>
    </div>
  );
}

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
      <div className="mono" style={{color: "var(--text-0)", wordBreak: "break-all"}}>{hostKey.type} {hostKey.fingerprint}</div>
    </div>
  );
}

export function NetworkDeviceModal({ assetId, target, device, vendors, kinds, close, onSaved }) {
  const [form, setForm] = useState({
    vendor: device?.vendor || vendors[0]?.id || "", kind: device?.kind || kinds[0]?.id || "",
    ssh_port: device?.ssh_port ?? 22, credential_id: device?.credential?.id ?? "",
  });
  const [credentials, setCredentials] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const update = (k, v) => setForm(f => ({ ...f, [k]: v }));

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
    run(async () => networkDevicesApi.save(assetId, deviceBody(target, form)));
  };
  const remove = () => {
    if (window.confirm("Remove the network device settings of this target? The target and its scans stay.")) {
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
              <label className="form-label" htmlFor="nd-port">SSH port</label>
              <input id="nd-port" className="form-input mono" inputMode="numeric" value={form.ssh_port} onChange={e => update("ssh_port", e.target.value)}/>
            </div>
          </div>
          <div className="form-help">
            Use a read-only account of the device, saved in Configuration → Credentials with the kind SSH.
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
