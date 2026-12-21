import React, { useCallback, useEffect, useState } from "react";
import { Icons } from "./icons.jsx";
import { getUser, isAdmin, osqueryApi } from "../api.js";
import { routeHash } from "./routes.js";
import { Modal, useSubmit } from "./Access.jsx";
import { seenText } from "./probesModel.js";
import {
  GRACE_OPTIONS, LINK_DURATIONS, agentLabel, agentsSummary, buildLabel, connectivityPill, deviceCounts, deviceName, encryptionLabel, eventLabel,
  filterItems, formatSize, installCommand, isAlarmEvent, linkState, maskedSecret, nodeActions, nodeStatus, osLabel,
  outdatedNodes, platformGroups, shortPlatformLabel, softwareSummary, sortedNodes, updaterLabel, updaterNotes,
  canUpdateNow, fileKind, rolloutFailures, rolloutStatus, setupSteps, trashNote, versionNotice,
} from "./osqueryModel.js";

// Settings > osquery: the client's PCs, Macs and Linux machines report to the
// platform through osquery. Each client has its own address and enrollment
// secret; new devices can be held until an administrator approves them.

export function OsqueryPanel() {
  const [settings, setSettings] = useState(null);
  const [nodes, setNodes] = useState([]);
  const [trash, setTrash] = useState([]);
  const [events, setEvents] = useState([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [secret, setSecret] = useState(null);       // revealed by an administrator
  const [copied, setCopied] = useState("");
  const [modal, setModal] = useState(null);         // {kind: "rotate"} | {kind: "block"|"trash"|"forget", node}
  const [opened, setOpened] = useState(null);       // id of the device shown in the drawer
  const [behindOnly, setBehindOnly] = useState(false);
  const admin = isAdmin();

  const refresh = useCallback(async () => {
    try {
      const s = await osqueryApi.settings();
      setSettings(s);
      if (s.configured) {
        const [n, t, e] = await Promise.all([osqueryApi.nodes(), osqueryApi.trash(), osqueryApi.events()]);
        setNodes(n); setTrash(t); setEvents(e);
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

  // An action of the update buttons, then the panel as it stands.
  const act = async (action) => {
    setBusy(true);
    try { await action(); await refresh(); }
    catch (e) { setError(e.message); }
    finally { setBusy(false); }
  };

  const counts = deviceCounts(settings);
  const behind = outdatedNodes(nodes);
  // The last one was updated while the filter was on: back to every device.
  const filtered = behindOnly && behind.length > 0;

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

            <VersionNotice notice={versionNotice(settings)} admin={admin} busy={busy} choose={v => save({ osquery_version: v })}/>

            <div style={{display: "grid", gridTemplateColumns: "repeat(5, 1fr)", gap: 12}}>
              <Counter label="Active" value={counts.active}/>
              <Counter label="Online" value={settings.devices?.online || 0}/>
              <Counter label="Silent for 15 min" value={settings.devices?.silent || 0} warn={(settings.devices?.silent || 0) > 0}/>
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
              <SilentDays value={settings.silent_days} disabled={!admin || busy} save={days => save({ silent_days: days })}/>
            </section>

            {admin && <InstallersSection settings={settings} busy={busy} save={save} setError={setError}/>}
            {admin && <UninstallSection settings={settings} setError={setError}/>}

            <AgentVersions settings={settings} admin={admin} busy={busy} save={save} act={act} open={setOpened}/>

            <section style={{display: "flex", flexDirection: "column", gap: 8}}>
              <div style={{display: "flex", alignItems: "center", gap: 12}}>
                <div style={{fontSize: 13, fontWeight: 600, color: "var(--text-0)"}}>Devices</div>
                {behind.length > 0 && (
                  <label style={{display: "flex", alignItems: "center", gap: 6, fontSize: 12.5, color: "var(--text-2)"}}>
                    <input type="checkbox" checked={behindOnly} style={{accentColor: "var(--brand)"}} onChange={e => setBehindOnly(e.target.checked)}/>
                    Only agents to update ({behind.length})
                  </label>
                )}
              </div>
              {nodes.length === 0
                ? <div style={{fontSize: 13, color: "var(--text-3)"}}>No device has enrolled yet.</div>
                : (
                  <table className="tbl">
                    <thead><tr><th>Device</th><th>System</th><th>Disk</th><th>Agent</th><th>Status</th><th>Last seen</th>{admin && <th style={{width: 150}}/>}</tr></thead>
                    <tbody>
                      {sortedNodes(filtered ? behind : nodes).map(node => {
                        const status = nodeStatus(node.status);
                        const link = connectivityPill(node);
                        const disk = encryptionLabel(node.disk_encryption);
                        const agent = agentLabel(node);
                        return (
                          <tr key={node.id} onClick={() => setOpened(node.id)} style={{cursor: "pointer"}} title="Show what this device sent">
                            <td>
                              <div style={{color: "var(--text-0)", fontWeight: 500}}>{deviceName(node)}</div>
                              <div style={{fontSize: 11, color: "var(--text-3)", fontFamily: "var(--font-mono, monospace)"}}>
                                {node.hardware_serial || node.host_identifier}
                              </div>
                            </td>
                            <td style={{fontSize: 12.5}}>
                              <div>{osLabel(node)}</div>
                              {buildLabel(node) && <div style={{fontSize: 11, color: "var(--text-3)"}}>{buildLabel(node)}</div>}
                            </td>
                            <td style={{fontSize: 12.5}}><Tone tone={disk.tone}>{disk.label}</Tone></td>
                            <td className="mono" style={{fontSize: 12, whiteSpace: "nowrap"}} title={agent.hint}><Tone tone={agent.tone}>{agent.label}</Tone>
                              {(node.pilot || node.updating || node.update_asked) && (
                                <div style={{fontSize: 11, color: "var(--text-3)"}}>
                                  {[node.pilot && "pilot", node.updating ? "updating…" : node.update_asked && "update asked"].filter(Boolean).join(" · ")}
                                </div>
                              )}
                            </td>
                            <td>
                              {link ? <span className={`status ${link.pill}`}>{link.label}</span>
                                    : <span className={`status ${status.pill}`}>{status.label}</span>}
                              {node.last_error && <div title={node.last_error} style={{fontSize: 11, color: "var(--sev-high)", marginTop: 2}}><Icons.AlertTriangle size={10}/> osquery error</div>}
                            </td>
                            <td style={{fontSize: 12.5}} title={node.last_seen_ip || ""}>{seenText(node.last_seen_at)}</td>
                            {admin && (
                              <td style={{textAlign: "right", whiteSpace: "nowrap"}} onClick={e => e.stopPropagation()}>
                                {nodeActions(node.status).includes("approve") && (
                                  <button className="btn btn-sm btn-primary" onClick={() => approve(node)}><Icons.Check size={12}/> Approve</button>
                                )}
                                {canUpdateNow(node) && (
                                  <button className="btn btn-ghost btn-icon btn-sm" title={`Update to osquery ${node.osquery_target} now`} aria-label="Update now"
                                          disabled={busy} onClick={() => act(() => osqueryApi.updateNow(node.id))}><Icons.Download size={13}/></button>
                                )}
                                {nodeActions(node.status).includes("block") && (
                                  <button className="btn btn-ghost btn-icon btn-sm" title="Block" aria-label="Block"
                                          onClick={() => setModal({ kind: "block", node })}><Icons.Lock size={13}/></button>
                                )}
                                {nodeActions(node.status).includes("trash") && (
                                  <button className="btn btn-ghost btn-icon btn-sm" title="Put in the trash" aria-label="Put in the trash"
                                          onClick={() => setModal({ kind: "trash", node })}><Icons.Trash size={13}/></button>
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

            {trash.length > 0 && (
              <TrashSection nodes={trash} admin={admin} busy={busy} restore={node => act(() => osqueryApi.restore(node.id))}
                            remove={node => setModal({ kind: "forget", node })}/>
            )}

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

      {opened && <NodeDrawer id={opened} close={() => setOpened(null)}/>}
      {modal?.kind === "rotate" && (
        <RotateModal close={() => setModal(null)} onSaved={async () => { setModal(null); setSecret(null); await refresh(); }}/>
      )}
      {DECISIONS[modal?.kind] && (
        <DecisionModal kind={modal.kind} node={modal.node} close={() => setModal(null)}
                       onSaved={async () => { setModal(null); await refresh(); }}/>
      )}
    </>
  );
}

// A newer osquery exists. Shown whatever version the client chose; the client's
// integrations are told too, once per version (app.osquery.announcements).
export function VersionNotice({ notice, admin = false, busy = false, choose = null, children = null }) {
  if (!notice) return null;
  return (
    <div role="status" style={{
      display: "flex", gap: 10, alignItems: "center", padding: "10px 14px", borderRadius: 8, fontSize: 13,
      border: "1px solid var(--brand)", background: "var(--brand-soft)",
    }}>
      <span style={{color: "var(--brand-text)"}}><Icons.Bell size={15}/></span>
      <div style={{flex: 1, minWidth: 0}}>
        <strong style={{color: "var(--text-0)"}}>{notice.title}</strong>
        <div style={{fontSize: 12.5, color: "var(--text-2)"}}>
          {notice.text}
          {notice.url && <> <a href={notice.url} target="_blank" rel="noreferrer" style={{color: "var(--brand-text)"}}>Release notes</a></>}
        </div>
      </div>
      {admin && choose && notice.kind === "offered" && (
        <button className="btn btn-sm btn-primary" disabled={busy} onClick={() => choose(notice.version)}>Use osquery {notice.version}</button>
      )}
      {children}
    </div>
  );
}

// Devices out of the list, kept a while in case someone wants them back.
function TrashSection({ nodes, admin, busy, restore, remove }) {
  return (
    <section style={{display: "flex", flexDirection: "column", gap: 8}}>
      <div style={{fontSize: 13, fontWeight: 600, color: "var(--text-0)"}}><Icons.Trash size={13}/> Trash ({nodes.length})</div>
      <table className="tbl">
        <thead><tr><th>Device</th><th>System</th><th>In the trash since</th><th>What happens next</th>{admin && <th style={{width: 190}}/>}</tr></thead>
        <tbody>
          {nodes.map(node => {
            const note = trashNote(node);
            return (
              <tr key={node.id}>
                <td>
                  <div style={{color: "var(--text-1)", fontWeight: 500}}>{deviceName(node)}</div>
                  <div style={{fontSize: 11, color: "var(--text-3)", fontFamily: "var(--font-mono, monospace)"}}>{node.hardware_serial || node.host_identifier}</div>
                </td>
                <td style={{fontSize: 12.5}}>{osLabel(node)}</td>
                <td style={{fontSize: 12.5}}>{seenText(node.trash?.since)}</td>
                <td style={{fontSize: 12.5}}><Tone tone={note.tone === "bad" ? "bad" : null}>{note.text}</Tone></td>
                {admin && (
                  <td style={{textAlign: "right", whiteSpace: "nowrap"}}>
                    <button className="btn btn-sm" disabled={busy} onClick={() => restore(node)}><Icons.Refresh size={12}/> Restore</button>{" "}
                    <button className="btn btn-ghost btn-icon btn-sm" title="Delete for good" aria-label="Delete for good" disabled={busy}
                            onClick={() => remove(node)}><Icons.X size={13}/></button>
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}

// Which agents run the version chosen for the client. Those behind update
// themselves when the client chose so, else the installer is run again on them.
function AgentVersions({ settings, admin, busy, save, act, open }) {
  const { behind, text } = agentsSummary(settings);
  const rollout = rolloutStatus(settings);
  return (
    <section style={{display: "flex", flexDirection: "column", gap: 6, fontSize: 13}}>
      <div style={{fontWeight: 600, color: "var(--text-0)"}}>Agent versions</div>
      <div style={{color: behind ? "var(--sev-high)" : "var(--text-2)"}}>
        {behind > 0 && <Icons.AlertTriangle size={12}/>} {text}
      </div>
      {updaterNotes(settings).map(note => (
        <div key={note} style={{fontSize: 12.5, color: "var(--sev-high)"}}><Icons.AlertTriangle size={12}/> {note}</div>
      ))}
      {behind > 0 && !settings.auto_update && (
        <div style={{fontSize: 12, color: "var(--text-3)"}}>
          {admin ? "Download the installer above and run it on them" : "An administrator can download the installer to run on them"}: they
          keep their identity and history, and show their new version within about an hour.
        </div>
      )}
      <label style={{display: "flex", alignItems: "flex-start", gap: 8, color: "var(--text-1)", marginTop: 4}}>
        <input type="checkbox" checked={settings.auto_update} disabled={!admin || busy} style={{accentColor: "var(--brand)", marginTop: 2}}
               onChange={e => save({ auto_update: e.target.checked })}/>
        <span>
          Update agents automatically
          <div style={{fontSize: 12, color: "var(--text-3)"}}>
            Every device behind osquery {settings.osquery_version} installs it on its own. Only official packages are installed, checked first, and
            never an older version than the one a device has. Choose one or a few devices as pilots (open a device below) to
            update them first: the others wait a day. Everything stops when updates fail.
          </div>
        </span>
      </label>
      {rollout && (
        <div style={{padding: "10px 12px", borderRadius: 8, background: "var(--surface-1)", display: "flex", flexDirection: "column", gap: 6}}>
          <div style={{display: "flex", alignItems: "center", gap: 12}}>
            <span style={{flex: 1}}><Tone tone={rollout.tone === "bad" ? "bad" : null}>{rollout.text}</Tone></span>
            {admin && rollout.action === "resume" && (
              <button className="btn btn-sm btn-primary" disabled={busy} onClick={() => act(osqueryApi.resumeUpdates)}><Icons.Refresh size={12}/> Resume updates</button>
            )}
            {admin && rollout.action === "everyone" && (
              <button className="btn btn-sm" disabled={busy} onClick={() => act(osqueryApi.updateEveryone)}>Update every device now</button>
            )}
          </div>
          {rolloutFailures(settings).slice(0, 10).map(f => (
            <div key={f.id} style={{fontSize: 12.5, color: "var(--sev-high)"}}>
              <button className="btn btn-ghost btn-sm" onClick={() => open(f.id)} title="Open this device"><Icons.AlertTriangle size={12}/> {f.text}</button>
              <span style={{color: "var(--text-3)"}}> {seenText(f.at)}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

const codeStyle = {
  flex: 1, minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", fontSize: 12.5,
  padding: "6px 10px", borderRadius: 6, background: "var(--surface-1)", color: "var(--text-1)",
};

// How long a switched-off device stays in the inventory (1 to 365 days).
function SilentDays({ value, disabled, save }) {
  const [days, setDays] = useState(value);
  useEffect(() => { setDays(value); }, [value]);
  const commit = (typed) => {
    const wanted = Number(typed);
    if (Number.isInteger(wanted) && wanted >= 1 && wanted <= 365) { if (wanted !== value) save(wanted); }
    else setDays(value);
  };
  return (
    <label style={{display: "flex", alignItems: "center", gap: 8, fontSize: 13, color: "var(--text-1)"}}>
      Remove a device from the inventory after
      <input className="form-input" type="number" min={1} max={365} style={{width: 76}} value={days} disabled={disabled} aria-label="Days of silence"
             onChange={e => setDays(e.target.value)} onBlur={e => commit(e.target.value)} onKeyDown={e => { if (e.key === "Enter") e.currentTarget.blur(); }}/>
      days without news. Until then it stays listed in its last known state.
    </label>
  );
}

// Installers: the client's version of osquery, one file per platform opened
// with a double-click (or an archive with scripts, for mass deployment), and
// temporary links for whoever deploys them without an account.
function InstallersSection({ settings, busy, save, setError }) {
  const [downloading, setDownloading] = useState(null);
  const [links, setLinks] = useState([]);
  const [linkModal, setLinkModal] = useState(false);
  const [created, setCreated] = useState(null);   // the link just created: its address is shown once
  const [copied, setCopied] = useState(false);

  const refreshLinks = useCallback(async () => {
    try { setLinks(await osqueryApi.links()); } catch (e) { setError(e.message); }
  }, [setError]);
  useEffect(() => { refreshLinks(); }, [refreshLinks]);

  const [scripts, setScripts] = useState(false);

  const download = async (platform) => {
    setDownloading(platform.id);
    try { await osqueryApi.installer(platform.id, platform.setup && !scripts ? "setup" : "archive"); setError(""); }
    catch (e) { setError(e.message); }
    finally { setDownloading(null); }
  };

  const revoke = async (link) => {
    try { await osqueryApi.revokeLink(link.id); await refreshLinks(); } catch (e) { setError(e.message); }
  };

  return (
    <section style={{display: "flex", flexDirection: "column", gap: 12}}>
      <div style={{fontSize: 13, fontWeight: 600, color: "var(--text-0)"}}>Installers</div>
      <div style={{display: "flex", alignItems: "center", gap: 10, fontSize: 13}}>
        <span style={{color: "var(--text-3)", width: 70}}>Version</span>
        <select className="form-input" style={{width: 200}} value={settings.osquery_version} disabled={busy}
                onChange={e => save({ osquery_version: e.target.value })} aria-label="osquery version">
          {settings.versions.map((v, i) => <option key={v} value={v}>osquery {v}{i === 0 ? " (newest)" : ""}</option>)}
        </select>
        <span style={{fontSize: 12, color: "var(--text-3)"}}>{settings.auto_update ? "Devices behind this version update themselves." : "Devices keep their version until the new installer is run on them."}</span>
      </div>
      {!settings.server_ca && (
        <div style={{fontSize: 12.5, color: "var(--sev-high)"}}>
          <Icons.AlertTriangle size={12}/> The platform's own CA was not found: installers trust public certificates only.
          With Caddy's internal CA, deploy again (scripts/deploy.sh exports it).
        </div>
      )}
      <div style={{display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12}}>
        {platformGroups(settings.platforms).map(group => (
          <div key={group.id} style={{padding: "10px 12px", borderRadius: 8, background: "var(--surface-1)", display: "flex", flexDirection: "column", gap: 6}}>
            <div style={{fontSize: 12.5, fontWeight: 600, color: "var(--text-1)"}}>{group.label}</div>
            {group.platforms.map(p => (
              <button key={p.id} className="btn btn-sm" style={{justifyContent: "flex-start"}} disabled={downloading !== null}
                      onClick={() => download(p)} title={`${p.package} — SHA-256 ${p.sha256}`}>
                {downloading === p.id ? <Icons.Refresh size={12} className="spin"/> : <Icons.Download size={12}/>}
                {" "}{shortPlatformLabel(p.label)} <span className="mono" style={{fontSize: 11, color: "var(--text-3)"}}>{scripts ? "archive" : fileKind(p, "archive")}</span>
                <span style={{marginLeft: "auto", color: "var(--text-3)", fontSize: 11}}>{formatSize(p.size)}</span>
              </button>
            ))}
            <HowToOpen files={scripts ? [] : group.platforms} command={installCommand(group.id)}/>
          </div>
        ))}
      </div>
      <label style={{display: "flex", alignItems: "center", gap: 8, fontSize: 12.5, color: "var(--text-2)"}}>
        <input type="checkbox" checked={scripts} style={{accentColor: "var(--brand)"}} onChange={e => setScripts(e.target.checked)}/>
        Archives with scripts instead, to deploy with a management tool
      </label>
      <div style={{fontSize: 12, color: "var(--text-3)"}}>
        Each one holds the official osquery (SHA-256 checked) and this client's settings and secret: keep it private.
        Downloads are recorded in the activity log. The first download of a version takes a little longer.
      </div>

      <div style={{display: "flex", alignItems: "center", gap: 8, marginTop: 4}}>
        <div style={{fontSize: 12.5, fontWeight: 600, color: "var(--text-1)"}}>Download links</div>
        <span style={{fontSize: 12, color: "var(--text-3)"}}>for the client's IT, who has no account</span>
        <button className="btn btn-sm" style={{marginLeft: "auto"}} onClick={() => { setCreated(null); setLinkModal(true); }}
                disabled={!settings.enabled}><Icons.Plus size={12}/> New link…</button>
      </div>
      {created && (
        <div style={{padding: "10px 12px", borderRadius: 8, background: "var(--surface-1)", display: "flex", flexDirection: "column", gap: 6}}>
          <div style={{fontSize: 12.5, color: "var(--text-1)"}}>Send this address to {created.label || "the client's IT"}. It is shown only now.</div>
          <div style={{display: "flex", gap: 8}}>
            <code style={codeStyle}>{created.url}</code>
            <button className="btn btn-sm" onClick={async () => { try { await navigator.clipboard.writeText(created.url); setCopied(true); } catch { setCopied(false); } }}>
              <Icons.Copy size={12}/> {copied ? "Copied" : "Copy"}
            </button>
          </div>
        </div>
      )}
      {links.length > 0 && (
        <table className="tbl">
          <thead><tr><th>For</th><th>State</th><th>Expires</th><th>Downloads</th><th style={{width: 60}}/></tr></thead>
          <tbody>
            {links.map(link => {
              const state = linkState(link.state);
              return (
                <tr key={link.id}>
                  <td>{link.label || <span style={{color: "var(--text-3)"}}>—</span>}</td>
                  <td><span className={`status ${state.pill}`}>{state.label}</span></td>
                  <td style={{fontSize: 12.5}}>{new Date(link.expires_at).toLocaleString()}</td>
                  <td style={{fontSize: 12.5}}>{link.download_count}{link.last_used_at ? ` · last ${seenText(link.last_used_at)}` : ""}</td>
                  <td style={{textAlign: "right"}}>
                    {link.state === "active" && (
                      <button className="btn btn-ghost btn-icon btn-sm" title="Revoke" aria-label="Revoke" onClick={() => revoke(link)}><Icons.Lock size={13}/></button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {linkModal && (
        <LinkModal close={() => setLinkModal(false)}
                   onCreated={async (link) => { setLinkModal(false); setCopied(false); setCreated(link); await refreshLinks(); }}/>
      )}
    </section>
  );
}

// What to do once the file is downloaded: a double-click, else the command to run.
export function HowToOpen({ files, command }) {
  const steps = setupSteps(files);
  if (!steps) return <div className="mono" style={{fontSize: 10.5, color: "var(--text-3)"}}>{command}</div>;
  return <div style={{fontSize: 11.5, color: "var(--text-3)"}}>{steps.open} {steps.warning}</div>;
}

// Removing osquery from a machine: one file, whatever way it was installed.
function UninstallSection({ settings, setError }) {
  const [downloading, setDownloading] = useState(null);
  const download = async (file, form) => {
    setDownloading(file.id);
    try { await osqueryApi.uninstaller(file.id, form); setError(""); }
    catch (e) { setError(e.message); }
    finally { setDownloading(null); }
  };
  return (
    <section style={{display: "flex", flexDirection: "column", gap: 8}}>
      <div style={{fontSize: 13, fontWeight: 600, color: "var(--text-0)"}}>Uninstall</div>
      <div style={{fontSize: 12.5, color: "var(--text-2)"}}>
        Open this file on the machine: osquery, its settings, its data and its update program are removed, and the device
        shows here as uninstalled. Put it in the trash afterwards. On Windows, osquery is also in the list of installed apps
        when the .exe installed it.
      </div>
      <div style={{display: "flex", flexWrap: "wrap", gap: 8}}>
        {(settings.uninstallers || []).map(u => (
          <button key={u.id} className="btn btn-sm" disabled={downloading !== null} onClick={() => download(u, u.setup ? "setup" : "script")}>
            {downloading === u.id ? <Icons.Refresh size={12} className="spin"/> : <Icons.Download size={12}/>} {u.label}
            {" "}<span className="mono" style={{fontSize: 11, color: "var(--text-3)"}}>{fileKind(u, "script")}</span>
          </button>
        ))}
      </div>
      <div style={{fontSize: 12, color: "var(--text-3)"}}>
        To deploy with a management tool:{" "}
        {[["windows", "PowerShell script"], ["macos", "macOS script"], ["linux-deb", "Linux script"]].map(([id, label], i) => (
          <span key={id}>{i > 0 && " · "}<button className="link-btn" style={{fontSize: 12}} disabled={downloading !== null}
                                                 onClick={() => download({ id }, "script")}>{label}</button></span>
        ))}
      </div>
    </section>
  );
}

function LinkModal({ close, onCreated }) {
  const [label, setLabel] = useState("");
  const [hours, setHours] = useState(72);
  const [link, setLink] = useState(null);
  const { submit, submitting, error } = useSubmit(async () => setLink(await osqueryApi.createLink({ label, hours })),
                                                  async () => {});
  useEffect(() => { if (link) onCreated(link); }, [link, onCreated]);
  return (
    <Modal title="New download link" icon={Icons.Download} close={close} onSubmit={submit} submitting={submitting}
           error={error} submitLabel="Create link" submittingLabel="Creating…">
      <div style={{fontSize: 13, color: "var(--text-2)"}}>
        Whoever opens the link downloads this client's installers, which hold its enrollment secret. The link expires
        on its own and can be revoked; every download is recorded.
      </div>
      <div>
        <label className="form-label">For</label>
        <input className="form-input" value={label} maxLength={120} placeholder="IT provider, name…" onChange={e => setLabel(e.target.value)}/>
      </div>
      <div>
        <label className="form-label">Valid for</label>
        <select className="form-input" value={hours} onChange={e => setHours(Number(e.target.value))}>
          {LINK_DURATIONS.map(d => <option key={d.hours} value={d.hours}>{d.label}</option>)}
        </select>
      </div>
    </Modal>
  );
}

const TONES = { ok: "var(--ok)", bad: "var(--sev-high)", muted: "var(--text-3)" };

function Tone({ tone, children }) {
  return <span style={{color: TONES[tone] || "inherit"}}>{children}</span>;
}

// What one device sent: system, disk, software and browser extensions.
export function NodeDrawer({ id, close }) {
  const [node, setNode] = useState(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState("system");
  const [query, setQuery] = useState("");

  useEffect(() => {
    let live = true;
    osqueryApi.node(id).then(n => { if (live) setNode(n); }).catch(e => { if (live) setError(e.message); });
    const onKey = (e) => { if (e.key === "Escape") close(); };
    document.addEventListener("keydown", onKey);
    return () => { live = false; document.removeEventListener("keydown", onKey); };
  }, [id, close]);

  const disk = encryptionLabel(node?.disk_encryption);
  const agent = agentLabel(node);
  const updater = updaterLabel(node);
  const software = filterItems(node?.software, query);
  const extensions = filterItems(node?.extensions, query);
  const tabs = [
    ["system", "System"],
    ["software", `Software${node ? ` (${node.software.length})` : ""}`],
    ["extensions", `Browser extensions${node ? ` (${node.extensions.length})` : ""}`],
  ];

  return (
    <>
      <div className="drawer-backdrop" onClick={close}/>
      <div className="drawer" role="dialog" aria-label="Device">
        <div className="drawer-head">
          <Icons.Monitor size={16}/>
          <span style={{fontSize: 14, fontWeight: 600, color: "var(--text-0)"}}>{node ? deviceName(node) : "Device"}</span>
          {node?.status === "active" && (
            <a className="btn btn-sm" style={{marginLeft: "auto"}}
               href={routeHash({ clientId: getUser()?.workspace_id, page: "live-queries", deviceId: node.id })}>
              <Icons.Search size={12}/> Ask this device
            </a>
          )}
          <button className="btn btn-ghost btn-icon btn-sm" onClick={close} style={{marginLeft: node?.status === "active" ? 0 : "auto"}} aria-label="Close"><Icons.X size={14}/></button>
        </div>
        <div className="drawer-body">
          {error && <div style={{color: "var(--err)", fontSize: 13}}><Icons.AlertTriangle size={13}/> {error}</div>}
          {!node && !error && <div style={{color: "var(--text-3)", fontSize: 13}}>Loading…</div>}
          {node && (
            <>
              <div style={{display: "flex", gap: 6, marginBottom: 16}}>
                {tabs.map(([key, label]) => (
                  <button key={key} className={`btn btn-sm ${tab === key ? "btn-primary" : "btn-ghost"}`}
                          onClick={() => { setTab(key); setQuery(""); }}>{label}</button>
                ))}
              </div>

              {tab === "system" && (
                <>
                  <dl className="activity-dl">
                    <dt>System</dt><dd>{osLabel(node)} {buildLabel(node)}</dd>
                    <dt>Kernel</dt><dd className="mono">{node.kernel_version || "—"}</dd>
                    <dt>Architecture</dt><dd>{node.arch || "—"}</dd>
                    <dt>Model</dt><dd>{node.hardware_model || "—"}</dd>
                    <dt>Serial number</dt><dd className="mono">{node.hardware_serial || "—"}</dd>
                    <dt>Disk encryption</dt><dd><Tone tone={disk.tone}>{disk.label}</Tone></dd>
                    <dt>osquery</dt><dd><Tone tone={agent.tone}>{agent.label}</Tone> <span style={{color: "var(--text-3)", fontSize: 12}}>{agent.hint}</span></dd>
                    <dt>Agent updates</dt><dd><Tone tone={updater.tone}>{updater.text}</Tone>{updater.at && <span style={{color: "var(--text-3)", fontSize: 12}}> {seenText(updater.at)}</span>}
                      {isAdmin() && node.status === "active" && <UpdateActions node={node} setNode={setNode} setError={setError}/>}</dd>
                    <dt>Last seen</dt><dd>{seenText(node.last_seen_at)}{node.last_seen_ip ? ` from ${node.last_seen_ip}` : ""}</dd>
                    <dt>Last inventory</dt><dd>{node.last_result_at ? seenText(node.last_result_at) : "not received yet"}</dd>
                    <dt>Host identifier</dt><dd className="mono" style={{fontSize: 11.5}}>{node.host_identifier}</dd>
                  </dl>
                  {node.last_error && (
                    <div style={{marginTop: 14, fontSize: 12.5, color: "var(--sev-high)"}}>
                      <Icons.AlertTriangle size={12}/> Last osquery error ({seenText(node.last_error_at)}): <span className="mono">{node.last_error}</span>
                    </div>
                  )}
                  {node.encryption_rows.length > 0 && (
                    <>
                      <div className="card-title" style={{margin: "20px 0 8px"}}>Disks</div>
                      <RowsTable rows={node.encryption_rows}/>
                    </>
                  )}
                </>
              )}

              {tab !== "system" && (
                <input className="form-input" placeholder="Search name, version, vendor…" value={query}
                       onChange={e => setQuery(e.target.value)} style={{marginBottom: 12}}/>
              )}
              {tab === "software" && (
                <>
                  <div style={{fontSize: 12, color: "var(--text-3)", marginBottom: 8}}>{softwareSummary(node.software)}</div>
                  <table className="tbl">
                    <thead><tr><th>Name</th><th>Version</th><th>Vendor</th><th>Kind</th></tr></thead>
                    <tbody>
                      {software.slice(0, 500).map((s, i) => (
                        <tr key={i}><td>{s.name}</td><td className="mono" style={{fontSize: 12}}>{s.version}</td>
                          <td style={{fontSize: 12, color: "var(--text-2)"}}>{s.vendor}</td><td style={{fontSize: 12}}>{s.kind}</td></tr>
                      ))}
                    </tbody>
                  </table>
                  {software.length > 500 && <div style={{fontSize: 12, color: "var(--text-3)", marginTop: 8}}>First 500 of {software.length}: search to narrow.</div>}
                </>
              )}
              {tab === "extensions" && (
                extensions.length === 0
                  ? <div style={{fontSize: 13, color: "var(--text-3)"}}>No browser extension.</div>
                  : <table className="tbl">
                      <thead><tr><th>Name</th><th>Version</th><th>Browser</th><th>User</th></tr></thead>
                      <tbody>
                        {extensions.map((e, i) => (
                          <tr key={i}><td><div>{e.name}</div><div className="mono" style={{fontSize: 10.5, color: "var(--text-3)"}}>{e.identifier}</div></td>
                            <td className="mono" style={{fontSize: 12}}>{e.version}</td><td>{e.browser}</td><td>{e.user}</td></tr>
                        ))}
                      </tbody>
                    </table>
              )}
            </>
          )}
        </div>
      </div>
    </>
  );
}

// Updating this device now, and whether it updates before the client's others.
function UpdateActions({ node, setNode, setError }) {
  const [busy, setBusy] = useState(false);
  const run = async (action) => {
    setBusy(true);
    try { const changed = await action(); setNode(n => ({ ...n, ...changed })); setError(""); }
    catch (e) { setError(e.message); }
    finally { setBusy(false); }
  };
  return (
    <div style={{display: "flex", alignItems: "center", gap: 12, marginTop: 6}}>
      {canUpdateNow(node) && (
        <button className="btn btn-sm" disabled={busy} onClick={() => run(() => osqueryApi.updateNow(node.id))}><Icons.Download size={12}/> Update now</button>
      )}
      {node.update_asked && !node.updating && (
        <button className="btn btn-sm btn-ghost" disabled={busy} onClick={() => run(() => osqueryApi.cancelUpdate(node.id))}>Cancel the update</button>
      )}
      <label style={{display: "flex", alignItems: "center", gap: 6, fontSize: 12.5}} title="A pilot updates before the client's other devices">
        <input type="checkbox" checked={!!node.pilot} disabled={busy} style={{accentColor: "var(--brand)"}}
               onChange={e => run(() => osqueryApi.setPilot(node.id, e.target.checked))}/>
        Pilot: updates first
      </label>
    </div>
  );
}

function RowsTable({ rows }) {
  const columns = Object.keys(rows[0] || {});
  return (
    <table className="tbl">
      <thead><tr>{columns.map(c => <th key={c}>{c.replace(/_/g, " ")}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={i}>{columns.map(c => <td key={c} style={{fontSize: 12}}>{r[c]}</td>)}</tr>)}</tbody>
    </table>
  );
}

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

const DECISIONS = {
  block: {
    title: "Block", icon: Icons.Lock, submitting: "Blocking…", run: id => osqueryApi.block(id),
    text: "Its key stops working at once, and it cannot enroll again until you put it in the trash and delete it for good.",
  },
  trash: {
    title: "Put in the trash", icon: Icons.Trash, submitting: "Moving…", run: id => osqueryApi.toTrash(id),
    text: "It leaves the devices and the inventory, and nothing it sends is kept. You can restore it from the trash, without "
        + "installing anything again. This does not uninstall osquery from the machine: use the uninstaller for that.",
  },
  forget: {
    title: "Delete for good", icon: Icons.Trash, submitting: "Deleting…", run: id => osqueryApi.forget(id),
    text: "The device and everything it sent are deleted; this cannot be undone. If osquery is still installed on it, it may "
        + "enroll again as a new device.",
  },
};

function DecisionModal({ kind, node, close, onSaved }) {
  const decision = DECISIONS[kind];
  const { submit, submitting, error } = useSubmit(() => decision.run(node.id), onSaved);
  return (
    <Modal title={`${decision.title}: ${deviceName(node)}`} icon={decision.icon} close={close} onSubmit={submit} submitting={submitting}
           error={error} danger submitLabel={decision.title} submittingLabel={decision.submitting}>
      <div style={{fontSize: 13, color: "var(--text-2)"}}>{decision.text}</div>
    </Modal>
  );
}
