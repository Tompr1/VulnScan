import React, { useCallback, useEffect, useState } from "react";
import { Icons } from "./icons.jsx";
import { isAdmin, osqueryApi } from "../api.js";
import { Modal, useSubmit } from "./Access.jsx";
import { seenText } from "./probesModel.js";
import {
  GRACE_OPTIONS, deviceCounts, deviceName, eventLabel, isAlarmEvent, maskedSecret, nodeActions, nodeStatus, osLabel,
  sortedNodes,
} from "./osqueryModel.js";

// Settings > osquery: the client's PCs, Macs and Linux machines report to the
// platform through osquery. Each client has its own address and enrollment
// secret; new devices can be held until an administrator approves them.

export function OsqueryPanel() {
  const [settings, setSettings] = useState(null);
  const [nodes, setNodes] = useState([]);
  const [events, setEvents] = useState([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [secret, setSecret] = useState(null);       // revealed by an administrator
  const [copied, setCopied] = useState("");
  const [modal, setModal] = useState(null);         // {kind: "rotate"} | {kind: "block"|"forget", node}
  const admin = isAdmin();

  const refresh = useCallback(async () => {
    try {
      const s = await osqueryApi.settings();
      setSettings(s);
      if (s.configured) {
        const [n, e] = await Promise.all([osqueryApi.nodes(), osqueryApi.events()]);
        setNodes(n); setEvents(e);
      }
      setError("");
    } catch (e) { setError(e.message); }
  }, []);

  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 15000);
    return () => clearInterval(t);
  }, [refresh]);

  const save = async (body) => {
    setBusy(true);
    try { setSettings(await osqueryApi.saveSettings(body)); await refresh(); }
    catch (e) { setError(e.message); }
    finally { setBusy(false); }
  };

  const reveal = async () => {
    try { setSecret((await osqueryApi.enrollSecret()).enroll_secret); }
    catch (e) { setError(e.message); }
  };

  const copy = async (what, value) => {
    try { await navigator.clipboard.writeText(value); setCopied(what); setTimeout(() => setCopied(""), 1500); }
    catch { setCopied(""); }
  };

  const approve = async (node) => {
    try { await osqueryApi.approve(node.id); await refresh(); }
    catch (e) { setError(e.message); }
  };

  const counts = deviceCounts(settings);

  return (
    <>
      <div className="card-head">
        <div>
          <div className="card-title">osquery agents</div>
          <div className="card-sub" style={{marginTop: 0}}>
            This client's PCs, Macs and Linux machines report to the platform with osquery. Phones stay on Intune.
          </div>
        </div>
        {settings?.configured && admin && (
          <label style={{display: "flex", alignItems: "center", gap: 8, fontSize: 12.5, color: "var(--text-2)"}}>
            <input type="checkbox" checked={settings.enabled} disabled={busy} style={{accentColor: "var(--brand)"}}
                   onChange={e => save({ enabled: e.target.checked })}/>
            Enrollment on
          </label>
        )}
      </div>
      <div className="card-body" style={{display: "flex", flexDirection: "column", gap: 18}}>
        {error && <div style={{color: "var(--err)", fontSize: 13}}><Icons.AlertTriangle size={13}/> {error}</div>}
        {!settings && !error && <div style={{color: "var(--text-3)", fontSize: 13}}>Loading…</div>}

        {settings && !settings.configured && (
          <div style={{display: "flex", flexDirection: "column", gap: 10, alignItems: "flex-start"}}>
            <div style={{fontSize: 13, color: "var(--text-2)", maxWidth: 620}}>
              Turning osquery on gives this client its own enrollment address and secret. Devices of other clients can
              never enroll here, and this client's devices are only ever seen by this client.
            </div>
            {admin
              ? <button className="btn btn-primary" disabled={busy} onClick={() => save({ enabled: true })}>
                  <Icons.Shield size={13}/> Turn on osquery for this client
                </button>
              : <div style={{fontSize: 13, color: "var(--text-3)"}}>An administrator of this client can turn it on.</div>}
          </div>
        )}

        {settings?.configured && (
          <>
            {!settings.enabled && (
              <div style={{fontSize: 13, color: "var(--sev-high)"}}>
                <Icons.AlertTriangle size={13}/> Enrollment is off: no device can enroll at this address.
              </div>
            )}

            <div style={{display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12}}>
              <Counter label="Active" value={counts.active}/>
              <Counter label="Waiting for approval" value={counts.pending} warn={counts.pending > 0}/>
              <Counter label="Blocked" value={counts.blocked}/>
            </div>

            <section style={{display: "flex", flexDirection: "column", gap: 10}}>
              <div style={{fontSize: 13, fontWeight: 600, color: "var(--text-0)"}}>Enrollment</div>
              <Field label="Address">
                <code style={codeStyle}>{settings.address?.url || "Set PUBLIC_URL on the platform"}</code>
                {settings.address?.url && (
                  <button className="btn btn-sm" onClick={() => copy("address", settings.address.url)}>
                    <Icons.Copy size={12}/> {copied === "address" ? "Copied" : "Copy"}
                  </button>
                )}
              </Field>
              {admin && (
                <Field label="Secret">
                  <code style={codeStyle}>{secret || maskedSecret(null)}</code>
                  {secret
                    ? <button className="btn btn-sm" onClick={() => copy("secret", secret)}><Icons.Copy size={12}/> {copied === "secret" ? "Copied" : "Copy"}</button>
                    : <button className="btn btn-sm" onClick={reveal}><Icons.Eye size={12}/> Show</button>}
                  <button className="btn btn-sm btn-ghost" onClick={() => setModal({ kind: "rotate" })}><Icons.Refresh size={12}/> Replace…</button>
                </Field>
              )}
              <div style={{fontSize: 12, color: "var(--text-3)"}}>
                Whoever holds the secret can add devices to this client, but cannot read anything.
                {settings.secret_rotated_at && <> Replaced {seenText(settings.secret_rotated_at)}.</>}
                {settings.previous_secret_valid_until && <> The previous one is accepted until {new Date(settings.previous_secret_valid_until).toLocaleString()}.</>}
              </div>
              <label style={{display: "flex", alignItems: "flex-start", gap: 8, fontSize: 13, color: "var(--text-1)", marginTop: 4}}>
                <input type="checkbox" checked={settings.require_approval} disabled={!admin || busy} style={{accentColor: "var(--brand)", marginTop: 2}}
                       onChange={e => save({ require_approval: e.target.checked })}/>
                <span>
                  Require approval of new devices
                  <div style={{fontSize: 12, color: "var(--text-3)"}}>
                    A new device, or one enrolling again, waits here until an administrator approves it; nothing it sends is kept before.
                  </div>
                </span>
              </label>
            </section>

            <section style={{display: "flex", flexDirection: "column", gap: 8}}>
              <div style={{fontSize: 13, fontWeight: 600, color: "var(--text-0)"}}>Devices</div>
              {nodes.length === 0
                ? <div style={{fontSize: 13, color: "var(--text-3)"}}>No device has enrolled yet.</div>
                : (
                  <table className="tbl">
                    <thead><tr><th>Device</th><th>System</th><th>osquery</th><th>Status</th><th>Last seen</th>{admin && <th style={{width: 150}}/>}</tr></thead>
                    <tbody>
                      {sortedNodes(nodes).map(node => {
                        const status = nodeStatus(node.status);
                        return (
                          <tr key={node.id}>
                            <td>
                              <div style={{color: "var(--text-0)", fontWeight: 500}}>{deviceName(node)}</div>
                              <div style={{fontSize: 11, color: "var(--text-3)", fontFamily: "var(--font-mono, monospace)"}}>
                                {node.hardware_serial || node.host_identifier}
                              </div>
                            </td>
                            <td style={{fontSize: 12.5}}>{osLabel(node)}</td>
                            <td style={{fontSize: 12.5}}>{node.osquery_version || "—"}</td>
                            <td><span className={`status ${status.pill}`}>{status.label}</span></td>
                            <td style={{fontSize: 12.5}} title={node.last_seen_ip || ""}>{seenText(node.last_seen_at)}</td>
                            {admin && (
                              <td style={{textAlign: "right", whiteSpace: "nowrap"}}>
                                {nodeActions(node.status).includes("approve") && (
                                  <button className="btn btn-sm btn-primary" onClick={() => approve(node)}><Icons.Check size={12}/> Approve</button>
                                )}
                                {nodeActions(node.status).includes("block") && (
                                  <button className="btn btn-ghost btn-icon btn-sm" title="Block" aria-label="Block"
                                          onClick={() => setModal({ kind: "block", node })}><Icons.Lock size={13}/></button>
                                )}
                                {nodeActions(node.status).includes("forget") && (
                                  <button className="btn btn-ghost btn-icon btn-sm" title="Forget" aria-label="Forget"
                                          onClick={() => setModal({ kind: "forget", node })}><Icons.Trash size={13}/></button>
                                )}
                              </td>
                            )}
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
            </section>

            {events.length > 0 && (
              <section style={{display: "flex", flexDirection: "column", gap: 6}}>
                <div style={{fontSize: 13, fontWeight: 600, color: "var(--text-0)"}}>Recent activity</div>
                {events.slice(0, 12).map(e => (
                  <div key={e.id} style={{display: "flex", gap: 10, fontSize: 12.5, color: isAlarmEvent(e) ? "var(--sev-high)" : "var(--text-2)"}}>
                    <span style={{width: 90, flexShrink: 0, color: "var(--text-3)"}}>{seenText(e.at)}</span>
                    <span style={{flex: 1}}>{eventLabel(e)}</span>
                    <span style={{color: "var(--text-3)", fontFamily: "var(--font-mono, monospace)", fontSize: 11}}>{e.host_identifier}{e.ip ? ` · ${e.ip}` : ""}</span>
                  </div>
                ))}
              </section>
            )}
          </>
        )}
      </div>

      {modal?.kind === "rotate" && (
        <RotateModal close={() => setModal(null)} onSaved={async () => { setModal(null); setSecret(null); await refresh(); }}/>
      )}
      {(modal?.kind === "block" || modal?.kind === "forget") && (
        <DecisionModal kind={modal.kind} node={modal.node} close={() => setModal(null)}
                       onSaved={async () => { setModal(null); await refresh(); }}/>
      )}
    </>
  );
}

const codeStyle = {
  flex: 1, minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", fontSize: 12.5,
  padding: "6px 10px", borderRadius: 6, background: "var(--surface-1)", color: "var(--text-1)",
};

function Counter({ label, value, warn = false }) {
  return (
    <div style={{padding: "10px 14px", borderRadius: 8, background: "var(--surface-1)"}}>
      <div style={{fontSize: 22, fontWeight: 600, color: warn ? "var(--sev-high)" : "var(--text-0)"}}>{value}</div>
      <div style={{fontSize: 12, color: "var(--text-3)"}}>{label}</div>
    </div>
  );
}

function Field({ label, children }) {
  return (
    <div style={{display: "flex", alignItems: "center", gap: 8}}>
      <span style={{width: 70, flexShrink: 0, fontSize: 12.5, color: "var(--text-3)"}}>{label}</span>
      {children}
    </div>
  );
}

function RotateModal({ close, onSaved }) {
  const [grace, setGrace] = useState(24);
  const { submit, submitting, error } = useSubmit(() => osqueryApi.rotateSecret(grace), onSaved);
  return (
    <Modal title="Replace the enrollment secret" icon={Icons.Key} close={close} onSubmit={submit} submitting={submitting}
           error={error} submitLabel="Replace">
      <div style={{fontSize: 13, color: "var(--text-2)"}}>
        Devices already enrolled are not affected: they sign with their own key. Installers holding the current secret
        stop working once it expires.
      </div>
      <div>
        <label className="form-label">Keep accepting the current secret</label>
        <select className="form-input" value={grace} onChange={e => setGrace(Number(e.target.value))}>
          {GRACE_OPTIONS.map(o => <option key={o.hours} value={o.hours}>{o.label}</option>)}
        </select>
      </div>
    </Modal>
  );
}

function DecisionModal({ kind, node, close, onSaved }) {
  const block = kind === "block";
  const { submit, submitting, error } = useSubmit(
    () => (block ? osqueryApi.block(node.id) : osqueryApi.forget(node.id)), onSaved);
  return (
    <Modal title={block ? `Block ${deviceName(node)}` : `Forget ${deviceName(node)}`} icon={block ? Icons.Lock : Icons.Trash}
           close={close} onSubmit={submit} submitting={submitting} error={error} danger
           submitLabel={block ? "Block" : "Forget"} submittingLabel={block ? "Blocking…" : "Forgetting…"}>
      <div style={{fontSize: 13, color: "var(--text-2)"}}>
        {block
          ? "Its key stops working at once, and it cannot enroll again until you forget it."
          : "The device is removed. If osquery is still installed on it, it may enroll again as a new device."}
      </div>
    </Modal>
  );
}
