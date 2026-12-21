import React, { useEffect, useState } from "react";
import { Icons } from "./icons.jsx";
import { sharedOsqueryApi } from "../api.js";
import { fileKind, formatSize, installCommand, platformGroups } from "./osqueryModel.js";
import { HowToOpen } from "./OsqueryPanel.jsx";

// The page a download link opens (#/osquery-download/<token>): no account.
// The token stays in the address's fragment, which the browser never sends;
// the page sends it in the body of its requests.

export function OsqueryDownloadPage({ token }) {
  const [info, setInfo] = useState(null);
  const [error, setError] = useState("");
  const [downloading, setDownloading] = useState(null);

  useEffect(() => {
    sharedOsqueryApi.info(token).then(setInfo).catch(e => setError(e.message));
  }, [token]);

  const [scripts, setScripts] = useState(false);

  const download = async (key, get) => {
    setDownloading(key);
    try { await get(); setError(""); }
    catch (e) { setError(e.message); }
    finally { setDownloading(null); }
  };

  return (
    <div className="login-shell-centered">
      <div className="login-bg-grid"/>
      <div className="login-card" style={{maxWidth: 640, width: "100%"}}>
        <div className="login-brand">
          <div className="nav-logo" style={{width: 36, height: 36, fontSize: 15}}>V</div>
          <div>
            <div style={{fontSize: 16, fontWeight: 600, color: "var(--text-0)"}}>v0cday</div>
            <div style={{fontSize: 12, color: "var(--text-3)", marginTop: 1}}>osquery installers</div>
          </div>
        </div>
        {!info && !error && <div style={{color: "var(--text-3)", fontSize: 13}}>Loading…</div>}
        {error && <div style={{color: "var(--err)", fontSize: 13}}><Icons.AlertTriangle size={13}/> {error}</div>}
        {info && (
          <div style={{display: "flex", flexDirection: "column", gap: 14}}>
            <div className="login-head">
              <h1 style={{fontSize: 20}}>osquery {info.osquery_version} for {info.client}</h1>
              <div className="login-sub">
                Install it on the client's PCs, Macs and Linux machines: they then report their system and software to
                the platform. This link expires on {new Date(info.expires_at).toLocaleString()}.
              </div>
            </div>
            {platformGroups(info.platforms).map(group => (
              <div key={group.id} style={{display: "flex", flexDirection: "column", gap: 6}}>
                <div style={{fontSize: 13, fontWeight: 600, color: "var(--text-1)"}}>{group.label}</div>
                <div style={{display: "flex", flexWrap: "wrap", gap: 8}}>
                  {group.platforms.map(p => (
                    <button key={p.id} className="btn btn-sm" disabled={downloading !== null} 
                            onClick={() => download(p.id, () => sharedOsqueryApi.installer(token, p.id, p.setup && !scripts ? "setup" : "archive"))}
                            title={`${p.package} — SHA-256 ${p.sha256}`}>
                      {downloading === p.id ? <Icons.Refresh size={12} className="spin"/> : <Icons.Download size={12}/>} {p.label} {scripts ? "archive" : fileKind(p, "archive")}
                      <span style={{color: "var(--text-3)", fontSize: 11, marginLeft: 6}}>{formatSize(p.size)}</span>
                    </button>
                  ))}
                </div>
                <HowToOpen files={scripts ? [] : group.platforms} command={installCommand(group.id)}/>
              </div>
            ))}
            <label style={{display: "flex", alignItems: "center", gap: 8, fontSize: 12.5, color: "var(--text-2)"}}>
              <input type="checkbox" checked={scripts} style={{accentColor: "var(--brand)"}} onChange={e => setScripts(e.target.checked)}/>
              Archives with scripts instead, to deploy with a management tool
            </label>
            <div style={{fontSize: 12, color: "var(--text-3)"}}>
              Each one holds the official osquery (its SHA-256 is checked) and the client's settings. Keep them private:
              they enroll devices for this client.
            </div>
            <div style={{display: "flex", flexDirection: "column", gap: 6, borderTop: "1px solid var(--line)", paddingTop: 12}}>
              <div style={{fontSize: 13, fontWeight: 600, color: "var(--text-1)"}}>Uninstall osquery</div>
              <div style={{display: "flex", flexWrap: "wrap", gap: 8}}>
                {(info.uninstallers || []).map(u => (
                  <button key={u.id} className="btn btn-sm btn-ghost" disabled={downloading !== null}
                          onClick={() => download(`un-${u.id}`, () => sharedOsqueryApi.uninstaller(token, u.id, u.setup && !scripts ? "setup" : "script"))}>
                    {downloading === `un-${u.id}` ? <Icons.Refresh size={12} className="spin"/> : <Icons.Download size={12}/>} {u.label} {scripts ? "script" : fileKind(u, "script")}
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
