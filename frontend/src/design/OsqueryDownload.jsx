import React, { useEffect, useState } from "react";
import { Icons } from "./icons.jsx";
import { sharedOsqueryApi } from "../api.js";
import { formatSize, installCommand, platformGroups } from "./osqueryModel.js";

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

  const download = async (platform) => {
    setDownloading(platform.id);
    try { await sharedOsqueryApi.installer(token, platform.id); setError(""); }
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
                <div style={{fontSize: 13, fontWeight: 600, color: "var(--text-1)"}}>{group.label}
                  <span className="mono" style={{fontWeight: 400, fontSize: 11, color: "var(--text-3)", marginLeft: 10}}>{installCommand(group.id)}</span>
                </div>
                <div style={{display: "flex", flexWrap: "wrap", gap: 8}}>
                  {group.platforms.map(p => (
                    <button key={p.id} className="btn btn-sm" disabled={downloading !== null} onClick={() => download(p)}
                            title={`${p.package} — SHA-256 ${p.sha256}`}>
                      {downloading === p.id ? <Icons.Refresh size={12} className="spin"/> : <Icons.Download size={12}/>} {p.label}
                      <span style={{color: "var(--text-3)", fontSize: 11, marginLeft: 6}}>{formatSize(p.size)}</span>
                    </button>
                  ))}
                </div>
              </div>
            ))}
            <div style={{fontSize: 12, color: "var(--text-3)"}}>
              Each archive holds the official osquery package, unmodified (its SHA-256 is checked before installing),
              the client's settings and an install script; see README.txt inside. Keep the archives private: they
              enroll devices for this client.
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
