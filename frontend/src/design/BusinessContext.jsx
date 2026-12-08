// Business context of a client: the set-up wizard asked when the client is
// new (CMDB or not, sector, critical services, network zones), the page that
// shows and edits it afterwards, and the window that describes one folder,
// target, device, account or zone (used from their own pages).
import React, { useCallback, useEffect, useState } from "react";
import { Icons } from "./icons.jsx";
import { assetsApi, businessContextApi, canEdit, isAdmin } from "../api.js";
import { Modal, useSubmit } from "./Access.jsx";
import {
  CMDB_TOOLS, CRITICALITY, ENVIRONMENT, EXPOSURE, REGULATIONS, SECTORS, WIZARD_STEPS,
  bodyFromForm, canLeaveStep, contextChips, criticalityLabel, formFromEntry, isEmptyBody, labelOf, looksLikeCidr,
  nextSteps, originText, slaFormFrom, slaFromForm, groupSuggestions, proposalText, refreshText, subjectsOf,
  CMDB_FIELDS, canImport, importText, withColumn, GLPI_ITEMTYPES, SYNC_FREQUENCIES, glpiForm, glpiBody, glpiStatusText,
  parseTargetLines, looksLikeServer, targetsText, placedText,
} from "./businessContextModel.js";

const KIND_TITLES = { asset: "folder", target: "target", device: "device", account: "account", zone: "network zone" };

// ── Small pieces ───────────────────────────────────────────────────────────

/** "Vital · Internet" chips, nothing when the context is unknown. */
export function ContextChips({ context, empty = null }) {
  const chips = contextChips(context);
  if (!chips.length) return empty;
  return (
    <span style={{display: "inline-flex", gap: 4, flexWrap: "wrap"}}>
      {chips.map(c => (
        <span key={c.key} className={`tag ${c.tone === "hot" ? "brand" : ""}`} style={{height: 20, fontSize: 11}}>{c.text}</span>
      ))}
    </span>
  );
}

/** Chips of a subject's effective context, and a button that edits it. */
export function ContextSummary({ kind, id, title, onChanged }) {
  const [context, setContext] = useState(null);
  const [open, setOpen] = useState(false);
  const load = useCallback(() => {
    businessContextApi.get(kind, id).then(r => setContext(r.effective)).catch(() => setContext(null));
  }, [kind, id]);
  useEffect(() => { load(); }, [load]);
  return (
    <>
      <span style={{display: "inline-flex", alignItems: "center", gap: 8}}>
        <ContextChips context={context}/>
        <button className="btn btn-sm" onClick={() => setOpen(true)} title="How critical it is, exposure, environment">
          <Icons.Target size={12}/> Business context
        </button>
      </span>
      {open && <ContextModal kind={kind} id={id} title={title} close={() => setOpen(false)}
                             onSaved={() => { setOpen(false); load(); onChanged?.(); }}/>}
    </>
  );
}

function Select({ value, onChange, options, placeholder, disabled }) {
  return (
    <select className="form-input" value={value ?? ""} disabled={disabled} onChange={e => onChange(e.target.value)}>
      <option value="">{placeholder}</option>
      {options.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
    </select>
  );
}

function Field({ label, help, children }) {
  return (
    <div>
      <label className="form-label">{label}</label>
      {children}
      {help && <div className="form-help">{help}</div>}
    </div>
  );
}

/** The five context fields; "inherit" placeholders show what is inherited. */
function ContextFields({ form, setForm, effective, self, disabled, requireCriticality = false }) {
  const set = (field) => (value) => setForm({ ...form, [field]: value });
  const inherited = (field, text) => {
    const origin = effective?.origins?.[field];
    if (!origin || (self && origin.kind === self.kind && origin.id === self.id)) return null;
    return `Inherited: ${text} — ${originText(origin, self)}`;
  };
  const criticalityHelp = form.criticality
    ? CRITICALITY.find(c => c.value === Number(form.criticality))?.hint
    : inherited("criticality", criticalityLabel(effective?.criticality))
      || (effective && !requireCriticality ? `Not set: ${criticalityLabel(effective.criticality, false)} is assumed.` : null);
  return (
    <>
      <div style={{display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12}}>
        <Field label="Criticality" help={criticalityHelp}>
          <Select value={form.criticality} onChange={set("criticality")} disabled={disabled}
                  placeholder={requireCriticality ? "Choose…" : "— inherit —"}
                  options={CRITICALITY.map(c => ({ value: c.value, label: `${c.value} · ${c.label}` }))}/>
        </Field>
        <Field label="Exposure" help={form.exposure ? null : inherited("exposure", labelOf(EXPOSURE, effective?.exposure))}>
          <Select value={form.exposure} onChange={set("exposure")} options={EXPOSURE} placeholder="— inherit —" disabled={disabled}/>
        </Field>
        <Field label="Environment" help={form.environment ? null : inherited("environment", labelOf(ENVIRONMENT, effective?.environment))}>
          <Select value={form.environment} onChange={set("environment")} options={ENVIRONMENT} placeholder="— inherit —" disabled={disabled}/>
        </Field>
      </div>
      <div style={{display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12}}>
        <Field label="Business service" help={form.business_service ? null : inherited("business_service", effective?.business_service)}>
          <input className="form-input" maxLength={255} value={form.business_service} disabled={disabled}
                 onChange={e => set("business_service")(e.target.value)} placeholder="ERP, payroll, website…"/>
        </Field>
        <Field label="Owner" help={form.owner ? null : inherited("owner", effective?.owner)}>
          <input className="form-input" maxLength={255} value={form.owner} disabled={disabled}
                 onChange={e => set("owner")(e.target.value)} placeholder="Team or person in charge"/>
        </Field>
      </div>
    </>
  );
}

// ── One subject ────────────────────────────────────────────────────────────

/** Describe one folder, target, device, account or zone. */
export function ContextModal({ kind, id, title, close, onSaved }) {
  const editable = canEdit();
  const [data, setData] = useState(null);
  const [form, setForm] = useState(formFromEntry(null));
  const [sla, setSla] = useState(slaFormFrom(null));
  const [asset, setAsset] = useState(null);
  const [loadError, setLoadError] = useState("");
  const [result, setResult] = useState(null);
  const [lines, setLines] = useState("");
  const parsed = parseTargetLines(lines);

  useEffect(() => {
    businessContextApi.get(kind, id).then(r => { setData(r); setForm(formFromEntry(r.entries.manual)); })
      .catch(e => setLoadError(e.message));
    if (kind === "asset") assetsApi.get(id).then(a => { setAsset(a); setSla(slaFormFrom(a.sla_overrides)); }).catch(() => {});
  }, [kind, id]);

  const self = { kind, id };
  const { submit, submitting, error } = useSubmit(async () => {
    const body = bodyFromForm(form);
    const r = isEmptyBody(body) ? await businessContextApi.clear(kind, id) : await businessContextApi.set(kind, id, body);
    if (kind === "asset" && asset) {
      const overrides = slaFromForm(sla);
      if (JSON.stringify(overrides) !== JSON.stringify(asset.sla_overrides || null)) {
        await assetsApi.update(id, { sla_overrides: overrides });
      }
    }
    if (kind === "asset" && parsed.targets.length) {
      const placed = await businessContextApi.addServiceTargets(id, { targets: parsed.targets });
      setResult({ ...r, findings_updated: Math.max(r.findings_updated || 0, placed.findings_updated || 0), placed });
    } else {
      setResult(r);
    }
  }, async () => {});

  if (result) {
    return (
      <Modal title="Business context saved" icon={Icons.Check} close={onSaved} onSubmit={(e) => { e.preventDefault(); onSaved(); }} submitLabel="Close">
        <div style={{fontSize: 13.5, color: "var(--text-1)"}}>
          {result.findings_updated
            ? `${result.findings_updated} open finding${result.findings_updated > 1 ? "s" : ""} changed priority or deadline.`
            : "No open finding changed priority."}
          {result.placed && placedText(result.placed) && <div style={{marginTop: 8}}>{placedText(result.placed)}</div>}
        </div>
      </Modal>
    );
  }

  const name = title || data?.subject?.name || `#${id}`;
  return (
    <Modal title={`Business context — ${name}`} icon={Icons.Target} close={close} onSubmit={submit} width={680}
           submitting={submitting} error={error || loadError} submitLabel="Save" canSubmit={editable && !!data && parsed.ok}>
      <div className="form-help" style={{marginTop: -4}}>
        What this {KIND_TITLES[kind]} is worth to the client. It sets the priority (P1–P4) of its findings
        {kind === "asset" ? ", and everything in this folder inherits it" : ""}
        {kind === "zone" ? ": every scan target in this range inherits it" : ""}. Leave a field on “inherit” to keep what comes from above.
      </div>
      {!data && !loadError && <div className="muted" style={{fontSize: 13}}>Loading…</div>}
      {data && <ContextFields form={form} setForm={setForm} effective={data.effective} self={self} disabled={!editable}/>}
      {data && Object.entries(data.entries).filter(([source]) => source !== "manual").map(([source, entry]) => (
        <div key={source} className="form-help">
          {source === "cmdb" ? "From the CMDB" : "Suggested by v0cday"}: {proposalText(entry)}
          {entry.status === "suggested" ? " — waiting for validation (Business context → Suggestions)" : ""}
          {entry.status === "rejected" ? " — turned down" : ""}. A value set here wins.
        </div>
      ))}
      {kind === "asset" && asset && (
        <div>
          <div className="eyebrow" style={{marginBottom: 6}}>Remediation deadlines for this folder (days)</div>
          <div style={{display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 10}}>
            {["P1", "P2", "P3", "P4"].map(p => (
              <Field key={p} label={p}>
                <input className="form-input mono" inputMode="numeric" value={sla[p]} disabled={!editable}
                       onChange={e => setSla({ ...sla, [p]: e.target.value })} placeholder="client policy"/>
              </Field>
            ))}
          </div>
          <div className="form-help">Empty: the client's SLA policy applies (Settings → SLA policies).</div>
        </div>
      )}
      {kind === "asset" && <FolderTargets assetId={id} lines={lines} setLines={setLines} disabled={!editable}/>}
    </Modal>
  );
}

// ── Servers and URLs of a service ──────────────────────────────────────────

/** One server or URL per line, read as it is typed. */
function TargetLinesField({ value, onChange, label = "Servers and URLs", disabled, autoFocus }) {
  const parsed = parseTargetLines(value);
  return (
    <Field label={label}>
      <textarea className="form-input mono" rows={4} value={value} disabled={disabled} autoFocus={autoFocus}
                onChange={e => onChange(e.target.value)} style={{height: "auto", padding: "8px 12px"}}
                placeholder={"192.168.3.254\nerp.corp.local\nhttps://erp.corp.local"}/>
      <div className="form-help">
        One per line: they become scan targets of the folder and inherit its context. No scan is started.
        {parsed.targets.length > 0 && <> <b>{parsed.targets.length} server{parsed.targets.length === 1 ? "" : "s"}</b>.</>}
      </div>
      {parsed.invalid.length > 0 && (
        <div className="form-help" style={{color: "var(--err)"}}>Not a server or a URL: {parsed.invalid.join(", ")}</div>
      )}
      {parsed.ranges.length > 0 && (
        <div className="form-help" style={{color: "var(--err)"}}>
          A range is a network zone, not a server: {parsed.ranges.join(", ")} (Network zones, below).
        </div>
      )}
    </Field>
  );
}

/** What a folder holds, and a field to add more. */
function FolderTargets({ assetId, lines, setLines, disabled, autoFocus }) {
  const [targets, setTargets] = useState(null);
  useEffect(() => { assetsApi.targets(assetId).then(setTargets).catch(() => setTargets([])); }, [assetId]);
  const shown = (targets || []).slice(0, 8);
  return (
    <div>
      <div className="eyebrow" style={{marginBottom: 6}}>Servers and URLs in this folder</div>
      {targets == null ? <div className="muted" style={{fontSize: 12.5}}>Loading…</div>
        : targets.length === 0
          ? <div style={{fontSize: 12.5, color: "var(--warn)", marginBottom: 8}}>{targetsText(0)}.</div>
          : (
            <div style={{display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 8}}>
              {shown.map(t => <span key={t.target} className="tag mono" style={{height: 20, fontSize: 11}}>{t.name ? `${t.name} (${t.target})` : t.target}</span>)}
              {targets.length > shown.length && <span className="muted" style={{fontSize: 12}}>and {targets.length - shown.length} more</span>}
            </div>
          )}
      {!disabled && <TargetLinesField label="Add servers and URLs" value={lines} onChange={setLines} autoFocus={autoFocus}/>}
    </div>
  );
}

/** "Add targets" of a service in the table. */
function TargetsModal({ service, close, onSaved }) {
  const [lines, setLines] = useState("");
  const [own, setOwn] = useState(false);
  const [ownForm, setOwnForm] = useState(formFromEntry(null));
  const parsed = parseTargetLines(lines);
  const { submit, submitting, error } = useSubmit(async () => {
    const placed = await businessContextApi.addServiceTargets(service.id, {
      targets: parsed.targets, context: own ? bodyFromForm(ownForm) : null,
    });
    await onSaved(placedText(placed));
  }, async () => {});
  return (
    <Modal title={`Servers and URLs of ${service.name}`} icon={Icons.Server} close={close} onSubmit={submit} width={680}
           submitting={submitting} error={error} submitLabel="Add them" canSubmit={parsed.ok && parsed.targets.length > 0}>
      <FolderTargets assetId={service.id} lines={lines} setLines={setLines} autoFocus/>
      <OwnContext own={own} setOwn={setOwn} form={ownForm} setForm={setOwnForm} service={service.name}/>
    </Modal>
  );
}

function OwnContext({ own, setOwn, form, setForm, service }) {
  return (
    <>
      <label style={{display: "flex", gap: 8, alignItems: "center", fontSize: 13}}>
        <input type="checkbox" checked={own} onChange={e => setOwn(e.target.checked)}/>
        Give {service ? "them" : "it"} a context of {service ? "their" : "its"} own (it wins over the service's)
      </label>
      {own && <ContextFields form={form} setForm={setForm}/>}
    </>
  );
}

/** The form of a new service, in the page's window and the set-up wizard.
 *  A name that is a server ("192.168.3.254") is caught: it can go into an
 *  existing service, or become a server of the new one. */
function useServiceDraft(services, onDone) {
  const [name, setName] = useState("");
  const [lines, setLines] = useState("");
  const [form, setForm] = useState({ ...formFromEntry(null), environment: "production" });
  const [mode, setMode] = useState("new");
  const [into, setInto] = useState("");
  const [own, setOwn] = useState(false);
  const [ownForm, setOwnForm] = useState(formFromEntry(null));
  const [isService, setIsService] = useState(false);
  const parsed = parseTargetLines(lines);
  const server = looksLikeServer(name) && !isService;
  const existing = mode === "existing";
  const intoService = services.find(s => String(s.id) === into);

  const reset = () => {
    setName(""); setLines(""); setForm({ ...formFromEntry(null), environment: "production" });
    setMode("new"); setInto(""); setOwn(false); setOwnForm(formFromEntry(null)); setIsService(false);
  };
  const submit = async () => {
    if (existing) {
      const placed = await businessContextApi.addServiceTargets(Number(into), {
        targets: [name.trim(), ...parsed.targets], context: own ? bodyFromForm(ownForm) : null,
      });
      reset();
      return onDone({ placed, service: intoService });
    }
    const created = await businessContextApi.createService({ name, ...bodyFromForm(form), targets: parsed.targets });
    reset();
    return onDone({ created, placed: created.targets });
  };
  const nameIsServer = parseTargetLines(name).targets.length === 1 && parseTargetLines(name).ok;
  const canSubmit = parsed.ok && (existing ? !!into && nameIsServer : !!name.trim() && !!form.criticality);

  const fields = (
    <>
      <Field label={existing ? "Server or URL" : "Service"}
             help={existing ? null : "A folder in Assets: its servers and URLs inherit its context."}>
        <input className="form-input" required autoFocus maxLength={255} value={name}
               onChange={e => { setName(e.target.value); setIsService(false); }} placeholder="ERP, payroll, e-shop…"/>
      </Field>
      {server && !existing && (
        <div style={{border: "1px solid var(--warn)", borderRadius: 8, padding: "10px 12px", fontSize: 13, display: "flex", flexDirection: "column", gap: 8}}>
          <div>
            <Icons.AlertTriangle size={13} style={{color: "var(--warn)"}}/> “{name.trim()}” looks like a server, not a service.
            A service is what the client's business runs on (ERP, payroll, e-shop); its servers go in it.
          </div>
          <div style={{display: "flex", gap: 6, flexWrap: "wrap"}}>
            {services.length > 0 && (
              <button type="button" className="btn btn-sm btn-primary" onClick={() => { setMode("existing"); setInto(String(services[0].id)); }}>
                Add it to an existing service
              </button>
            )}
            <button type="button" className="btn btn-sm" onClick={() => {
              setLines([name.trim(), lines].filter(Boolean).join("\n")); setName("");
            }}>It is a server of this new service</button>
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setIsService(true)}>It is the service's name</button>
          </div>
        </div>
      )}
      {existing ? (
        <>
          <Field label="Service to add it to">
            <select className="form-input" value={into} onChange={e => setInto(e.target.value)}>
              {services.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </Field>
          <OwnContext own={own} setOwn={setOwn} form={ownForm} setForm={setOwnForm}/>
          <TargetLinesField label="Other servers and URLs of this service (optional)" value={lines} onChange={setLines}/>
          <div>
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setMode("new")}>
              <Icons.ChevronLeft size={11}/> Create a new service instead
            </button>
          </div>
        </>
      ) : (
        <>
          <ContextFields form={form} setForm={setForm} requireCriticality/>
          <TargetLinesField value={lines} onChange={setLines}/>
        </>
      )}
    </>
  );
  return { fields, submit, canSubmit, existing, intoService };
}

function ServiceModal({ services, close, onSaved }) {
  const draft = useServiceDraft(services, ({ placed, service }) =>
    onSaved([service ? `Added to ${service.name}.` : "", placedText(placed)].filter(Boolean).join(" ")));
  const { submit, submitting, error } = useSubmit(draft.submit, async () => {});
  return (
    <Modal title={draft.existing ? "Add a server to a service" : "Add a critical service"} icon={draft.existing ? Icons.Server : Icons.Folder}
           close={close} onSubmit={submit} width={680} submitting={submitting} error={error}
           submitLabel={draft.existing ? `Add to ${draft.intoService?.name || "the service"}` : "Add the service"}
           canSubmit={draft.canSubmit}>
      {draft.fields}
    </Modal>
  );
}

// ── Page ───────────────────────────────────────────────────────────────────

export function BusinessContextPage() {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [wizard, setWizard] = useState(false);
  const [modal, setModal] = useState(null);
  const [notice, setNotice] = useState("");
  const editable = canEdit();

  const refresh = useCallback(async () => {
    try { setData(await businessContextApi.overview()); setError(""); }
    catch (e) { setError(e.message); }
  }, []);
  useEffect(() => { refresh(); }, [refresh]);

  if (!data) {
    return error
      ? <div style={{color: "var(--err)", fontSize: 13}}><Icons.AlertTriangle size={13}/> {error}</div>
      : <div className="empty">Loading…</div>;
  }
  if (editable && (wizard || data.profile.onboarding === "pending")) {
    return <SetupWizard initial={data} onClose={async () => { setWizard(false); await refresh(); }}/>;
  }

  const services = data.described.filter(d => d.kind === "asset");
  const others = data.described.filter(d => d.kind !== "asset");
  const p = data.profile;
  return (
    <>
      <div className="ph">
        <div>
          <h1>Business context</h1>
          <div className="sub">How critical, exposed and live the client's assets are: it turns findings into priorities (P1–P4).</div>
        </div>
        <div className="actions">
          {editable && <button className="btn" onClick={() => setWizard(true)}><Icons.Sparkles size={14}/> Run the set-up again</button>}
        </div>
      </div>
      {error && <div style={{color: "var(--err)", marginBottom: 14, fontSize: 13}}><Icons.AlertTriangle size={13}/> {error}</div>}
      {notice && (
        <div className="card" style={{padding: "10px 16px", marginBottom: 16, fontSize: 13, display: "flex", alignItems: "center", gap: 10}}>
          <Icons.Check size={13} style={{color: "var(--ok)"}}/> {notice}
          <button className="btn btn-ghost btn-icon btn-sm" style={{marginLeft: "auto"}} onClick={() => setNotice("")}><Icons.X size={11}/></button>
        </div>
      )}
      {p.onboarding === "skipped" && (
        <div className="card" style={{padding: "12px 16px", marginBottom: 16, fontSize: 13, color: "var(--text-2)"}}>
          The set-up was skipped: priorities follow severities until services, zones or assets are described.
        </div>
      )}

      <SuggestionsCard editable={editable} onChanged={refresh}/>
      <CmdbCard editable={editable} onChanged={refresh}/>

      <div style={{display: "grid", gridTemplateColumns: "1fr 2fr", gap: 16, marginBottom: 16}}>
        <div className="card">
          <div className="card-head"><div className="card-title">Client</div></div>
          <div className="card-body">
            <dl className="dl">
              <dt>CMDB</dt><dd>{p.has_cmdb == null ? "—" : p.has_cmdb ? labelOf(CMDB_TOOLS, p.cmdb_tool) : "None"}</dd>
              <dt>Sector</dt><dd>{labelOf(SECTORS, p.sector)}</dd>
              <dt>Regulations</dt><dd>{p.regulations.length ? p.regulations.map(r => labelOf(REGULATIONS, r)).join(", ") : "—"}</dd>
            </dl>
          </div>
        </div>
        <div className="card">
          <div className="card-head" style={{display: "flex", justifyContent: "space-between", alignItems: "center"}}>
            <div className="card-title">Critical services <span className="muted" style={{fontWeight: 400, marginLeft: 6}}>{services.length}</span></div>
            {editable && <button className="btn btn-sm btn-primary" onClick={() => setModal({ kind: "service" })}><Icons.Plus size={11}/> Add a service</button>}
          </div>
          <div className="card-body flush">
            {services.length === 0
              ? <div className="empty" style={{padding: 24}}>No folder described yet. A critical service is a folder: what you put in it inherits its criticality.</div>
              : <DescribedTable rows={services} showKind={false} onEdit={editable ? (d) => setModal({ kind: "context", subject: d }) : null}
                               onTargets={editable ? (d) => setModal({ kind: "targets", service: d }) : null}/>}
          </div>
        </div>
      </div>

      <div className="card" style={{marginBottom: 16}}>
        <div className="card-head" style={{display: "flex", justifyContent: "space-between", alignItems: "center"}}>
          <div className="card-title">Network zones <span className="muted" style={{fontWeight: 400, marginLeft: 6}}>{data.zones.length}</span></div>
          {editable && <button className="btn btn-sm btn-primary" onClick={() => setModal({ kind: "zone" })}><Icons.Plus size={11}/> Add a zone</button>}
        </div>
        <div className="card-body flush">
          <ZonesTable zones={data.zones} editable={editable}
                      onContext={(z) => setModal({ kind: "context", subject: { kind: "zone", id: z.id, name: `${z.name} (${z.cidr})` } })}
                      onEdit={(z) => setModal({ kind: "zone", zone: z })}
                      onDelete={async (z) => {
                        if (!confirm(`Delete the zone ${z.name} (${z.cidr})? Targets in it stop inheriting its context.`)) return;
                        try { await businessContextApi.deleteZone(z.id); await refresh(); } catch (e) { setError(e.message); }
                      }}/>
        </div>
      </div>

      <div className="card">
        <div className="card-head"><div className="card-title">Targets, devices and accounts described <span className="muted" style={{fontWeight: 400, marginLeft: 6}}>{others.length}</span></div></div>
        <div className="card-body flush">
          {others.length === 0
            ? <div className="empty" style={{padding: 24}}>Describe a single target, device or account from its page (“Business context” button).</div>
            : <DescribedTable rows={others} onEdit={editable ? (d) => setModal({ kind: "context", subject: d }) : null}/>}
        </div>
      </div>

      {modal?.kind === "service" && (
        <ServiceModal services={services} close={() => setModal(null)}
                      onSaved={async (text) => { setModal(null); setNotice(text); await refresh(); }}/>
      )}
      {modal?.kind === "targets" && (
        <TargetsModal service={modal.service} close={() => setModal(null)}
                      onSaved={async (text) => { setModal(null); setNotice(text); await refresh(); }}/>
      )}
      {modal?.kind === "zone" && <ZoneModal zone={modal.zone} close={() => setModal(null)} onSaved={async () => { setModal(null); await refresh(); }}/>}
      {modal?.kind === "context" && (
        <ContextModal kind={modal.subject.kind} id={modal.subject.id} title={modal.subject.name}
                      close={() => setModal(null)} onSaved={async () => { setModal(null); await refresh(); }}/>
      )}
    </>
  );
}

function DescribedTable({ rows, onEdit, onTargets, showKind = true }) {
  const showTargets = !showKind;
  return (
    <table className="tbl">
      <thead><tr><th>Name</th>{showKind && <th style={{width: 110}}>Kind</th>}{showTargets && <th style={{width: 230}}>Targets</th>}<th style={{width: 140}}>Criticality</th><th style={{width: 140}}>Exposure</th><th style={{width: 120}}>Environment</th><th>Owner</th><th style={{width: 60}}></th></tr></thead>
      <tbody>
        {rows.map(d => (
          <tr key={`${d.kind}-${d.id}`}>
            <td>
              <span style={{color: "var(--text-0)", fontWeight: 500}}>{d.name}</span>
              {d.business_service && d.business_service !== d.name && <span className="muted" style={{fontSize: 12, marginLeft: 8}}>{d.business_service}</span>}
            </td>
            {showKind && <td className="muted" style={{fontSize: 12.5}}>{KIND_TITLES[d.kind]}</td>}
            {showTargets && <td><TargetsCell service={d} onTargets={onTargets}/></td>}
            <td>{d.criticality ? criticalityLabel(d.criticality) : <span className="muted">inherit</span>}</td>
            <td>{d.exposure ? labelOf(EXPOSURE, d.exposure) : <span className="muted">inherit</span>}</td>
            <td>{d.environment ? labelOf(ENVIRONMENT, d.environment) : <span className="muted">inherit</span>}</td>
            <td>{d.owner || <span className="muted">—</span>}</td>
            <td>{onEdit && <button className="btn btn-ghost btn-icon btn-sm" title="Edit" onClick={() => onEdit(d)}><Icons.Edit size={12}/></button>}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function TargetsCell({ service, onTargets }) {
  const count = service.targets || 0;
  if (!count) {
    return (
      <div style={{display: "flex", flexDirection: "column", gap: 4, alignItems: "flex-start"}}>
        <span style={{fontSize: 12, color: "var(--warn)"}}>{targetsText(0)}</span>
        {onTargets && <button className="btn btn-sm" onClick={() => onTargets(service)}><Icons.Plus size={10}/> Add targets</button>}
      </div>
    );
  }
  return (
    <span style={{display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12.5}}>
      {targetsText(count)}
      {onTargets && <button className="btn btn-ghost btn-icon btn-sm" title="Add targets" onClick={() => onTargets(service)}><Icons.Plus size={11}/></button>}
    </span>
  );
}

function ZonesTable({ zones, editable, onContext, onEdit, onDelete }) {
  if (!zones.length) {
    return <div className="empty" style={{padding: 24}}>No zone yet. A zone (the DMZ, the server VLAN…) gives every scan target in its range its context.</div>;
  }
  return (
    <table className="tbl">
      <thead><tr><th>Zone</th><th style={{width: 180}}>Range</th><th style={{width: 140}}>Criticality</th><th style={{width: 140}}>Exposure</th><th style={{width: 120}}>Environment</th><th style={{width: 120}}></th></tr></thead>
      <tbody>
        {zones.map(z => (
          <tr key={z.id}>
            <td><span style={{color: "var(--text-0)", fontWeight: 500}}>{z.name}</span></td>
            <td className="mono" style={{fontSize: 12.5}}>{z.cidr}</td>
            <td>{z.context?.criticality ? criticalityLabel(z.context.criticality) : <span className="muted">—</span>}</td>
            <td>{z.context?.exposure ? labelOf(EXPOSURE, z.context.exposure) : <span className="muted">—</span>}</td>
            <td>{z.context?.environment ? labelOf(ENVIRONMENT, z.context.environment) : <span className="muted">—</span>}</td>
            <td style={{textAlign: "right"}}>
              {editable && <>
                <button className="btn btn-ghost btn-icon btn-sm" title="Business context" onClick={() => onContext(z)}><Icons.Target size={12}/></button>
                <button className="btn btn-ghost btn-icon btn-sm" title="Rename or change the range" onClick={() => onEdit(z)}><Icons.Edit size={12}/></button>
                <button className="btn btn-ghost btn-icon btn-sm" title="Delete" onClick={() => onDelete(z)}><Icons.Trash size={12}/></button>
              </>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function ZoneModal({ zone, close, onSaved }) {
  const [name, setName] = useState(zone?.name || "");
  const [cidr, setCidr] = useState(zone?.cidr || "");
  const [form, setForm] = useState(formFromEntry(null));
  const { submit, submitting, error } = useSubmit(
    () => zone ? businessContextApi.updateZone(zone.id, { name, cidr })
               : businessContextApi.createZone({ name, cidr, ...bodyFromForm(form) }),
    onSaved);
  const cidrOk = looksLikeCidr(cidr);
  return (
    <Modal title={zone ? `Zone ${zone.name}` : "Add a network zone"} icon={Icons.Globe} close={close} onSubmit={submit}
           width={zone ? 460 : 680} submitting={submitting} error={error} submitLabel={zone ? "Save" : "Add the zone"}
           canSubmit={!!name.trim() && cidrOk}>
      <div style={{display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12}}>
        <Field label="Name">
          <input className="form-input" required autoFocus maxLength={255} value={name} onChange={e => setName(e.target.value)} placeholder="DMZ, server VLAN…"/>
        </Field>
        <Field label="Range" help={cidr && !cidrOk ? "An IP range such as 10.1.0.0/16" : null}>
          <input className="form-input mono" required value={cidr} onChange={e => setCidr(e.target.value)} placeholder="192.168.10.0/24"/>
        </Field>
      </div>
      {!zone && <ContextFields form={form} setForm={setForm}/>}
    </Modal>
  );
}

// ── Set-up wizard ──────────────────────────────────────────────────────────

function SetupWizard({ initial, onClose }) {
  const [step, setStep] = useState(0);
  const [profile, setProfile] = useState(initial.profile);
  const [services, setServices] = useState(initial.described.filter(d => d.kind === "asset"));
  const [zones, setZones] = useState(initial.zones);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const current = WIZARD_STEPS[step].id;

  const saveProfile = async (changes) => {
    const r = await businessContextApi.setProfile(changes);
    setProfile(r);
    return r;
  };
  const run = async (action) => {
    setBusy(true); setError("");
    try { await action(); } catch (e) { setError(e.message); } finally { setBusy(false); }
  };
  const next = () => run(async () => {
    if (current === "cmdb") await saveProfile({ has_cmdb: profile.has_cmdb, ...(profile.has_cmdb ? { cmdb_tool: profile.cmdb_tool } : {}) });
    if (current === "client") await saveProfile({ sector: profile.sector || null, regulations: profile.regulations });
    setStep(step + 1);
  });
  const finish = (onboarding) => run(async () => { await saveProfile({ onboarding }); await onClose(); });

  return (
    <>
      <div className="ph">
        <div>
          <h1>Set up the business context</h1>
          <div className="sub">A few questions so findings get the right priority (P1–P4). Nothing here is required: skip whatever you do not know yet.</div>
        </div>
        <div className="actions">
          <button className="btn" disabled={busy} onClick={() => finish(profile.onboarding === "done" ? "done" : "skipped")}>
            {profile.onboarding === "done" ? "Close" : "Not now"}
          </button>
        </div>
      </div>

      <div style={{display: "flex", gap: 8, marginBottom: 16, flexWrap: "wrap"}}>
        {WIZARD_STEPS.map((s, i) => (
          <span key={s.id} className={`tag ${i === step ? "brand" : ""}`} style={{opacity: i > step ? 0.6 : 1}}>
            {i < step ? <Icons.Check size={10}/> : `${i + 1}.`} {s.title}
          </span>
        ))}
      </div>

      <div className="card">
        <div className="card-body" style={{padding: "22px 26px", display: "flex", flexDirection: "column", gap: 16}}>
          {current === "cmdb" && <CmdbStep profile={profile} setProfile={setProfile}/>}
          {current === "client" && <ClientStep profile={profile} setProfile={setProfile}/>}
          {current === "services" && <ServicesStep services={services} setServices={setServices} setError={setError}/>}
          {current === "zones" && <ZonesStep zones={zones} setZones={setZones} setError={setError}/>}
          {current === "summary" && <SummaryStep profile={profile} services={services} zones={zones}/>}
          {error && <div style={{color: "var(--err)", fontSize: 12.5}}><Icons.AlertTriangle size={12}/> {error}</div>}
          <div style={{display: "flex", gap: 8, justifyContent: "flex-end", borderTop: "1px solid var(--line)", paddingTop: 14}}>
            {step > 0 && <button className="btn" disabled={busy} onClick={() => setStep(step - 1)}>Back</button>}
            {current !== "summary"
              ? <button className="btn btn-primary" disabled={busy || !canLeaveStep(current, profile)} onClick={next}>
                  Next <Icons.ArrowRight size={12}/>
                </button>
              : <button className="btn btn-primary" disabled={busy} onClick={() => finish("done")}><Icons.Check size={12}/> Finish</button>}
          </div>
        </div>
      </div>
    </>
  );
}

function Choice({ checked, onClick, title, body }) {
  return (
    <button type="button" onClick={onClick} style={{
      textAlign: "left", padding: "14px 16px", borderRadius: 8, cursor: "pointer", flex: 1,
      border: `1px solid ${checked ? "var(--brand)" : "var(--line-strong)"}`,
      background: checked ? "var(--brand-soft)" : "transparent",
    }}>
      <div style={{fontWeight: 600, color: "var(--text-0)", fontSize: 14}}>{title}</div>
      <div style={{fontSize: 12.5, color: "var(--text-2)", marginTop: 4}}>{body}</div>
    </button>
  );
}

function CmdbStep({ profile, setProfile }) {
  return (
    <>
      <div style={{fontSize: 15, fontWeight: 600, color: "var(--text-0)"}}>Does the client keep a CMDB?</div>
      <div style={{display: "flex", gap: 12}}>
        <Choice checked={profile.has_cmdb === true} onClick={() => setProfile({ ...profile, has_cmdb: true })}
                title="Yes, it has one" body="Its criticalities and owners will be imported; describe the essentials meanwhile."/>
        <Choice checked={profile.has_cmdb === false} onClick={() => setProfile({ ...profile, has_cmdb: false, cmdb_tool: null })}
                title="No CMDB" body="Describe the critical services and zones; v0cday will then suggest criticalities from what scans find."/>
      </div>
      {profile.has_cmdb && (
        <Field label="Which tool?">
          <div style={{display: "flex", gap: 8, flexWrap: "wrap"}}>
            {CMDB_TOOLS.map(t => (
              <button key={t.value} type="button" className={`btn btn-sm ${profile.cmdb_tool === t.value ? "btn-primary" : ""}`}
                      onClick={() => setProfile({ ...profile, cmdb_tool: t.value })}>{t.label}</button>
            ))}
          </div>
        </Field>
      )}
    </>
  );
}

function ClientStep({ profile, setProfile }) {
  const toggle = (value) => {
    const has = profile.regulations.includes(value);
    setProfile({ ...profile, regulations: has ? profile.regulations.filter(r => r !== value) : [...profile.regulations, value] });
  };
  return (
    <>
      <div style={{fontSize: 15, fontWeight: 600, color: "var(--text-0)"}}>About the client</div>
      <Field label="Sector">
        <Select value={profile.sector} onChange={v => setProfile({ ...profile, sector: v || null })} options={SECTORS} placeholder="—"/>
      </Field>
      <Field label="Regulations it is under" help="They shape reports and, later, which assets are suggested as vital.">
        <div style={{display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6}}>
          {REGULATIONS.map(r => (
            <label key={r.value} className="login-check">
              <input type="checkbox" checked={profile.regulations.includes(r.value)} onChange={() => toggle(r.value)}/>
              <span>{r.label}</span>
            </label>
          ))}
        </div>
      </Field>
    </>
  );
}

function ServicesStep({ services, setServices, setError }) {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const draft = useServiceDraft(services, ({ created, placed, service }) => {
    if (created) {
      setServices([...services, { kind: "asset", id: created.asset_id, name: created.subject.name, ...created.entries.manual,
                                  targets: Object.keys(created.targets.ids).length }]);
    } else {
      setServices(services.map(s => s.id === service.id ? { ...s, targets: (s.targets || 0) + placed.added.length } : s));
    }
    setNotice([service ? `Added to ${service.name}.` : "", placedText(placed)].filter(Boolean).join(" "));
  });
  const add = async (e) => {
    e.preventDefault();
    setBusy(true); setError(""); setNotice("");
    try { await draft.submit(); } catch (err) { setError(err.message); } finally { setBusy(false); }
  };
  return (
    <>
      <div>
        <div style={{fontSize: 15, fontWeight: 600, color: "var(--text-0)"}}>Which services can the client not do without?</div>
        <div className="form-help">Each becomes a folder in Assets. Give its servers and URLs: their findings take its criticality.</div>
      </div>
      {services.length > 0 && <DescribedTable rows={services} showKind={false}/>}
      {notice && <div className="form-help" style={{color: "var(--ok)"}}><Icons.Check size={11}/> {notice}</div>}
      <form onSubmit={add} style={{display: "flex", flexDirection: "column", gap: 12, padding: 14, border: "1px dashed var(--line-strong)", borderRadius: 8}}>
        {draft.fields}
        <div>
          <button className="btn btn-sm btn-primary" type="submit" disabled={busy || !draft.canSubmit}>
            <Icons.Plus size={11}/> {draft.existing ? `Add to ${draft.intoService?.name || "the service"}` : "Add this service"}
          </button>
        </div>
      </form>
    </>
  );
}

function ZonesStep({ zones, setZones, setError }) {
  const [name, setName] = useState("");
  const [cidr, setCidr] = useState("");
  const [form, setForm] = useState(formFromEntry(null));
  const [busy, setBusy] = useState(false);
  const add = async (e) => {
    e.preventDefault();
    setBusy(true); setError("");
    try {
      const r = await businessContextApi.createZone({ name, cidr, ...bodyFromForm(form) });
      setZones([...zones, r]);
      setName(""); setCidr(""); setForm(formFromEntry(null));
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  };
  return (
    <>
      <div>
        <div style={{fontSize: 15, fontWeight: 600, color: "var(--text-0)"}}>Which network ranges matter?</div>
        <div className="form-help">The DMZ (exposed to the internet), the production servers, the test lab… Every scan target in a range inherits its context.</div>
      </div>
      {zones.length > 0 && <ZonesTable zones={zones} editable={false}/>}
      <form onSubmit={add} style={{display: "flex", flexDirection: "column", gap: 12, padding: 14, border: "1px dashed var(--line-strong)", borderRadius: 8}}>
        <div style={{display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12}}>
          <Field label="Name"><input className="form-input" maxLength={255} value={name} onChange={e => setName(e.target.value)} placeholder="DMZ"/></Field>
          <Field label="Range" help={cidr && !looksLikeCidr(cidr) ? "An IP range such as 10.1.0.0/16" : null}>
            <input className="form-input mono" value={cidr} onChange={e => setCidr(e.target.value)} placeholder="192.168.10.0/24"/>
          </Field>
        </div>
        <ContextFields form={form} setForm={setForm}/>
        <div><button className="btn btn-sm btn-primary" type="submit" disabled={busy || !name.trim() || !looksLikeCidr(cidr)}><Icons.Plus size={11}/> Add this zone</button></div>
      </form>
    </>
  );
}

function SummaryStep({ profile, services, zones }) {
  return (
    <>
      <div style={{fontSize: 15, fontWeight: 600, color: "var(--text-0)"}}>Ready</div>
      <dl className="dl">
        <dt>CMDB</dt><dd>{profile.has_cmdb == null ? "—" : profile.has_cmdb ? labelOf(CMDB_TOOLS, profile.cmdb_tool) : "None"}</dd>
        <dt>Sector</dt><dd>{labelOf(SECTORS, profile.sector)}</dd>
        <dt>Critical services</dt><dd>{services.length ? services.map(s => s.name).join(", ") : "—"}</dd>
        <dt>Network zones</dt><dd>{zones.length ? zones.map(z => `${z.name} (${z.cidr})`).join(", ") : "—"}</dd>
      </dl>
      <ul style={{margin: 0, paddingLeft: 18, fontSize: 13, lineHeight: 1.7, color: "var(--text-1)"}}>
        {nextSteps(profile, { services: services.length, zones: zones.length }).map(s => <li key={s}>{s}</li>)}
      </ul>
    </>
  );
}

// ── CMDB ───────────────────────────────────────────────────────────────────

const CMDB_TABS = [["matched", "Recognized"], ["never_scanned", "Never scanned"], ["not_in_cmdb", "Not in the CMDB"]];

/** The client's last CMDB import and its reconciliation with what v0cday
 * scans and manages. */
function CmdbCard({ editable, onChanged }) {
  const [data, setData] = useState(null);
  const [tab, setTab] = useState("matched");
  const [file, setFile] = useState(null);       // chosen file: opens the import window
  const [glpi, setGlpi] = useState(null);       // the client's GLPI connection, if any
  const [glpiOpen, setGlpiOpen] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const inputRef = React.useRef(null);
  const admin = isAdmin();

  const load = useCallback(async () => {
    try {
      const [cmdb, connection] = await Promise.all([businessContextApi.cmdb(), businessContextApi.glpi()]);
      setData(cmdb); setGlpi(connection); setError("");
    } catch (e) { setError(e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);

  // While a sync runs in the worker, look again every few seconds.
  const syncing = glpi?.last_sync_status === "queued";
  useEffect(() => {
    if (!syncing) return undefined;
    let tries = 0;
    const timer = setInterval(async () => {
      tries += 1;
      try {
        const connection = await businessContextApi.glpi();
        if (connection?.last_sync_status !== "queued" || tries > 100) {
          clearInterval(timer);
          setMessage("");
          await load(); await onChanged?.();
        }
      } catch { clearInterval(timer); }
    }, 3000);
    return () => clearInterval(timer);
  }, [syncing, load, onChanged]);

  const syncNow = async () => {
    try { setGlpi(await businessContextApi.syncGlpi()); setMessage(""); setError(""); }
    catch (e) { setError(e.message); }
  };

  const forget = async () => {
    if (!confirm("Forget the CMDB import? Its items and the context they gave are removed (what people set stays).")) return;
    try { await businessContextApi.forgetCmdb(); setMessage("CMDB import forgotten."); await load(); await onChanged?.(); }
    catch (e) { setError(e.message); }
  };

  if (!data) return error ? <div style={{color: "var(--err)", fontSize: 13, marginBottom: 16}}>{error}</div> : null;
  const imported = data.import;
  const groups = {
    matched: data.items.filter(i => i.matches.length),
    never_scanned: data.items.filter(i => !i.matches.length),
    not_in_cmdb: data.not_in_cmdb,
  };
  return (
    <div className="card" style={{marginBottom: 16}}>
      <div className="card-head" style={{display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12}}>
        <div>
          <div className="card-title">CMDB</div>
          <div style={{fontSize: 12, color: "var(--text-3)", marginTop: 2}}>
            {imported
              ? `${imported.file_name || "Import"} · ${new Date(imported.imported_at).toLocaleString("en-US", {month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"})} · ${data.counts.items} items, ${data.counts.matched} recognized`
              : "Connect the client's GLPI, or import its CMDB export (CSV or Excel from GLPI, ServiceNow, iTop or a spreadsheet): its criticalities go to the targets and devices it describes."}
          </div>
          {glpi && (
            <div style={{fontSize: 12, marginTop: 4, color: glpi.last_sync_status === "error" ? "var(--err)" : "var(--text-2)"}}>
              <Icons.External size={10}/> GLPI {glpi.url.replace(/^https?:\/\//, "").replace(/\/apirest\.php$/, "")}
              {glpi.entity_id != null ? ` · entity ${glpi.entity_id}` : ""} · {labelOf(SYNC_FREQUENCIES, glpi.sync_frequency)} · {glpiStatusText(glpi)}
            </div>
          )}
        </div>
        {editable && (
          <div style={{display: "flex", gap: 8, flexShrink: 0}}>
            {imported && <button className="btn btn-sm" onClick={forget}><Icons.Trash size={11}/> Forget</button>}
            {glpi && <button className="btn btn-sm" disabled={syncing} onClick={syncNow}><Icons.Refresh size={11}/> {syncing ? "Syncing…" : "Sync now"}</button>}
            {admin && <button className={`btn btn-sm ${glpi ? "" : "btn-primary"}`} onClick={() => setGlpiOpen(true)}>
              <Icons.External size={11}/> {glpi ? "GLPI settings" : "Connect GLPI"}
            </button>}
            <CmdbExportButton onError={setError}/>
            <button className={`btn btn-sm ${glpi ? "" : "btn-primary"}`} onClick={() => inputRef.current?.click()}>
              <Icons.Download size={11} style={{transform: "rotate(180deg)"}}/> {imported ? "Import a file" : "Import a CMDB export"}
            </button>
            <input ref={inputRef} type="file" accept=".csv,.txt,.xlsx,.xlsm" style={{display: "none"}}
                   onChange={e => { setFile(e.target.files?.[0] || null); e.target.value = ""; }}/>
          </div>
        )}
      </div>
      {(message || error) && <div style={{padding: "10px 16px 0", fontSize: 12.5, color: error ? "var(--err)" : "var(--text-1)"}}>{error || message}</div>}
      {imported && (
        <>
          <div style={{padding: "10px 16px 0"}}><div className="tabs">
            {CMDB_TABS.map(([key, label]) => (
              <button key={key} className={`tab ${tab === key ? "active" : ""}`} onClick={() => setTab(key)}>
                {label} <span className="badge">{groups[key].length}</span>
              </button>
            ))}
          </div></div>
          <div className="card-body flush">
            {tab === "not_in_cmdb"
              ? <NotInCmdbTable rows={groups.not_in_cmdb}/>
              : <CmdbItemsTable items={groups[tab]} selectable={editable && tab === "never_scanned"}
                                onAdded={async (text) => { setMessage(text); await load(); await onChanged?.(); }}/>}
          </div>
        </>
      )}
      {glpiOpen && <GlpiModal connection={glpi} close={() => setGlpiOpen(false)}
                              onSaved={async (text) => { setGlpiOpen(false); setMessage(text); await load(); }}/>}
      {file && <CmdbImportModal file={file} close={() => setFile(null)}
                                onImported={async (text) => { setFile(null); setMessage(text); setTab("matched"); await load(); await onChanged?.(); }}/>}
    </div>
  );
}

/** The light CMDB as v0cday knows it, to hand over or edit and import back. */
function CmdbExportButton({ onError }) {
  const [busy, setBusy] = useState(false);
  const run = async (fmt) => {
    setBusy(true);
    try { await businessContextApi.exportCmdb(fmt); } catch (e) { onError(e.message); } finally { setBusy(false); }
  };
  return (
    <div style={{display: "flex"}} title="Every scanned host and managed device with its business context: a first CMDB to hand over, or to edit and import back">
      <button className="btn btn-sm" disabled={busy} onClick={() => run("xlsx")}><Icons.Download size={11}/> Export</button>
      <button className="btn btn-sm" disabled={busy} onClick={() => run("csv")} style={{marginLeft: -1}}>CSV</button>
    </div>
  );
}

function CmdbItemsTable({ items, selectable, onAdded }) {
  const [selected, setSelected] = useState([]);
  const [folders, setFolders] = useState([]);
  const [folder, setFolder] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    if (selectable) assetsApi.list().then(list => setFolders(list.map(a => ({ value: a.id, label: a.name })))).catch(() => {});
  }, [selectable]);
  if (!items.length) return <div className="empty" style={{padding: 22}}>None.</div>;
  const toggle = (id) => setSelected(selected.includes(id) ? selected.filter(x => x !== id) : [...selected, id]);
  const add = async () => {
    setBusy(true); setError("");
    try {
      const r = await businessContextApi.cmdbAddTargets(selected, Number(folder));
      setSelected([]);
      await onAdded(`${r.added} scan target${r.added === 1 ? "" : "s"} added to the folder.`);
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };
  return (
    <>
      {selectable && (
        <div style={{display: "flex", gap: 8, alignItems: "center", padding: "10px 16px", borderBottom: "1px solid var(--line)", fontSize: 12.5}}>
          <span className="muted">Put the selected items in a folder as scan targets:</span>
          <select className="form-input" style={{height: 28, maxWidth: 220}} value={folder} onChange={e => setFolder(e.target.value)}>
            <option value="">Choose a folder…</option>
            {folders.map(f => <option key={f.value} value={f.value}>{f.label}</option>)}
          </select>
          <button className="btn btn-sm btn-primary" disabled={busy || !folder || !selected.length} onClick={add}>
            <Icons.Plus size={11}/> Add {selected.length || ""}
          </button>
          {error && <span style={{color: "var(--err)"}}>{error}</span>}
        </div>
      )}
      <table className="tbl">
        <thead><tr>
          {selectable && <th style={{width: 34}}></th>}
          <th>Item</th><th style={{width: 230}}>Context</th><th>Service · owner</th><th>{selectable ? "Row" : "Recognized as"}</th>
        </tr></thead>
        <tbody>
          {items.map(item => (
            <tr key={item.id}>
              {selectable && <td><input type="checkbox" checked={selected.includes(item.id)} onChange={() => toggle(item.id)}
                                        disabled={!item.addresses.length && !item.name}/></td>}
              <td>
                <div style={{color: "var(--text-0)", fontWeight: 500}}>{item.name || item.addresses[0] || item.serial}</div>
                <div className="mono muted" style={{fontSize: 11.5}}>{[...item.addresses, item.serial].filter(Boolean).join(" · ")}</div>
                {item.problems.map(p => <div key={p} style={{fontSize: 11.5, color: "var(--sev-medium)"}}>{p}</div>)}
              </td>
              <td>{proposalText(item)}</td>
              <td style={{fontSize: 12.5}}>{[item.business_service, item.owner].filter(Boolean).join(" · ") || <span className="muted">—</span>}</td>
              <td style={{fontSize: 12.5}}>
                {selectable ? <span className="muted">{item.row}</span> : item.matches.map(m => (
                  <div key={`${m.kind}-${m.id}-${m.name}`}>{m.name} <span className="muted">{KIND_TITLES[m.kind]}{m.folder ? ` in ${m.folder}` : ""}</span></div>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function NotInCmdbTable({ rows }) {
  if (!rows.length) return <div className="empty" style={{padding: 22}}>Everything scanned or managed is in the CMDB.</div>;
  return (
    <table className="tbl">
      <thead><tr><th>Scanned or managed, missing from the CMDB</th><th style={{width: 140}}>Kind</th><th>Folder</th></tr></thead>
      <tbody>
        {rows.map(r => (
          <tr key={`${r.kind}-${r.id}-${r.name}-${r.asset_id}`}>
            <td style={{color: "var(--text-0)"}}>{r.name}</td>
            <td className="muted" style={{fontSize: 12.5}}>{KIND_TITLES[r.kind]}</td>
            <td style={{fontSize: 12.5}}>{r.folder || <span className="muted">—</span>}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Which column holds what, checked on the first items before importing. */
function CmdbImportModal({ file, close, onImported }) {
  const [preview, setPreview] = useState(null);
  const [mapping, setMapping] = useState(null);
  const [scale, setScale] = useState("ascending");
  const [loadError, setLoadError] = useState("");

  const read = useCallback(async (nextMapping, nextScale) => {
    try {
      const r = await businessContextApi.cmdbPreview(file, nextMapping, nextScale);
      setPreview(r); setMapping(r.mapping); setScale(r.scale); setLoadError("");
    } catch (e) { setLoadError(e.message); }
  }, [file]);
  useEffect(() => { read(null, null); }, [read]);

  const { submit, submitting, error } = useSubmit(async () => {
    const r = await businessContextApi.cmdbImport(file, mapping, scale);
    await onImported(importText(r));
  }, async () => {});

  const change = (field, value) => { const next = withColumn(mapping, field, value); setMapping(next); read(next, scale); };
  return (
    <Modal title={`Import ${file.name}`} icon={Icons.FileText} close={close} onSubmit={submit} width={900}
           submitting={submitting} error={error || loadError} submitLabel="Import" submittingLabel="Importing…"
           canSubmit={!!preview && canImport(mapping)}>
      {!preview && !loadError && <div className="muted" style={{fontSize: 13}}>Reading the file…</div>}
      {preview && (
        <>
          <div className="form-help" style={{marginTop: -4}}>
            {preview.rows} rows. Check which column holds what: each item is recognized by its name, IP address or serial number.
            This import replaces the previous one; what people set by hand still wins.
          </div>
          <ColumnMapping columns={preview.headers} mapping={mapping} onChange={change}/>
          {mapping?.criticality != null && <ScaleChoice scale={scale} onChange={(value) => { setScale(value); read(mapping, value); }}/>}
          <PreviewItems rows={preview.preview}/>
        </>
      )}
    </Modal>
  );
}

/** The first items of an import, as v0cday will read them. */
function PreviewItems({ rows }) {
  return (
    <div>
      <div className="eyebrow" style={{marginBottom: 6}}>First items, as they will be read</div>
      {!rows.length ? <div className="muted" style={{fontSize: 12.5}}>No item to show with these columns.</div> : (
        <table className="tbl">
          <thead><tr><th>Item</th><th>Context</th><th>Service · owner</th></tr></thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={`${r.row}-${i}`}>
                <td>
                  <div style={{color: "var(--text-0)"}}>{r.name || r.addresses[0] || r.serial}</div>
                  <div className="mono muted" style={{fontSize: 11.5}}>{[...r.addresses, r.serial].filter(Boolean).join(" · ")}</div>
                </td>
                <td>
                  {proposalText(r)}
                  {r.problems.map(p => <div key={p} style={{fontSize: 11.5, color: "var(--sev-medium)"}}>{p}</div>)}
                </td>
                <td style={{fontSize: 12.5}}>{[r.business_service, r.owner].filter(Boolean).join(" · ") || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

/** Which column holds what, by its label (in GLPI, or in the file). */
function ColumnMapping({ columns, mapping, onChange, byLabel = false }) {
  return (
    <div style={{display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 10}}>
      {CMDB_FIELDS.map(f => (
        <Field key={f.value} label={f.label}>
          <select className="form-input" value={mapping?.[f.value] ?? ""} onChange={e => onChange(f.value, e.target.value)}>
            <option value="">— none —</option>
            {columns.map((h, i) => <option key={`${i}-${h}`} value={byLabel ? h : i}>{h}</option>)}
          </select>
        </Field>
      ))}
    </div>
  );
}

function ScaleChoice({ scale, onChange }) {
  return (
    <Field label="Criticality scale">
      <div style={{display: "flex", gap: 8}}>
        {[["ascending", "5 is the most critical"], ["descending", "1 is the most critical (ServiceNow)"]].map(([value, label]) => (
          <button key={value} type="button" className={`btn btn-sm ${scale === value ? "btn-primary" : ""}`}
                  onClick={() => onChange(value)}>{label}</button>
        ))}
      </div>
    </Field>
  );
}

/** The client's GLPI: address, tokens, entity, item types; then the
 * columns to read, checked on its first items. */
function GlpiModal({ connection, close, onSaved }) {
  const [form, setForm] = useState(() => glpiForm(connection));
  const [removeAppToken, setRemoveAppToken] = useState(false);
  const [read, setRead] = useState(null);          // what the last test read
  const [mapping, setMapping] = useState(connection?.mapping || null);
  const [scale, setScale] = useState(connection?.scale || null);
  const [testing, setTesting] = useState(false);
  const [testError, setTestError] = useState("");
  const update = (key, value) => setForm(f => ({ ...f, [key]: value }));
  const stored = !!connection;

  const test = async (nextMapping = mapping, nextScale = scale) => {
    setTesting(true); setTestError("");
    try {
      const r = await businessContextApi.testGlpi(glpiBody(form, { mapping: nextMapping, scale: nextScale, removeAppToken }));
      setRead(r); setMapping(r.mapping); setScale(r.scale);
    } catch (e) { setTestError(e.message); } finally { setTesting(false); }
  };

  const { submit, submitting, error } = useSubmit(async () => {
    await businessContextApi.saveGlpi(glpiBody(form, { mapping, scale, removeAppToken }));
    await businessContextApi.syncGlpi();
    await onSaved("GLPI connection saved: the first sync is running.");
  }, async () => {});

  const forget = async () => {
    if (!confirm("Disconnect GLPI? Its tokens are forgotten; the items it brought stay until the next import.")) return;
    try { await businessContextApi.forgetGlpi(); await onSaved("GLPI disconnected."); }
    catch (e) { setTestError(e.message); }
  };

  const toggleType = (value) => update("itemtypes", form.itemtypes.includes(value)
    ? form.itemtypes.filter(t => t !== value) : GLPI_ITEMTYPES.map(t => t.value).filter(t => t === value || form.itemtypes.includes(t)));
  const changeColumn = (field, value) => { const next = { ...mapping, [field]: value || null }; setMapping(next); test(next, scale); };
  return (
    <Modal title={stored ? "GLPI settings" : "Connect GLPI"} icon={Icons.External} close={close} onSubmit={submit} width={900}
           submitting={submitting} error={error || testError} submitLabel="Save and sync" submittingLabel="Saving…"
           canSubmit={(!!read || stored) && canImport(mapping) && form.itemtypes.length > 0}>
      <div className="form-help" style={{marginTop: -4}}>
        v0cday reads GLPI through its REST API (Setup &gt; General &gt; API: enable it, and the login with a user token),
        with the API token of a user who can read the chosen items (its preferences &gt; Remote access keys). Read only:
        nothing is written to GLPI. GLPI must be reachable from v0cday.
      </div>
      <div style={{display: "grid", gridTemplateColumns: "2fr 1fr", gap: 10}}>
        <Field label="Address of GLPI">
          <input className="form-input" value={form.url} placeholder="https://glpi.example.com" onChange={e => update("url", e.target.value)}/>
        </Field>
        <Field label="Entity ID" help="An MSP's GLPI: the client's entity (sub-entities included). Empty: all those of the user.">
          <input className="form-input mono" inputMode="numeric" value={form.entity_id} placeholder="all"
                 onChange={e => update("entity_id", e.target.value.replace(/[^0-9]/g, ""))}/>
        </Field>
        <Field label="User API token">
          <input className="form-input mono" type="password" autoComplete="off" value={form.user_token}
                 placeholder={stored ? "stored: leave empty to keep it" : ""} onChange={e => update("user_token", e.target.value)}/>
        </Field>
        <Field label="App-Token (optional)">
          <input className="form-input mono" type="password" autoComplete="off" value={form.app_token}
                 placeholder={connection?.has_app_token ? "stored: leave empty to keep it" : "if the API client asks for one"}
                 onChange={e => { update("app_token", e.target.value); setRemoveAppToken(false); }}/>
          {connection?.has_app_token && !form.app_token && (
            <label style={{fontSize: 11.5, display: "flex", gap: 6, marginTop: 4}} className="muted">
              <input type="checkbox" checked={removeAppToken} onChange={e => setRemoveAppToken(e.target.checked)}/> Remove the stored App-Token
            </label>
          )}
        </Field>
      </div>
      <div style={{display: "flex", gap: 24, alignItems: "flex-end", flexWrap: "wrap"}}>
        <Field label="Items to read">
          <div style={{display: "flex", gap: 14}}>
            {GLPI_ITEMTYPES.map(t => (
              <label key={t.value} style={{fontSize: 13, display: "flex", gap: 6, alignItems: "center"}}>
                <input type="checkbox" checked={form.itemtypes.includes(t.value)} onChange={() => toggleType(t.value)}/> {t.label}
              </label>
            ))}
          </div>
        </Field>
        <Field label="Sync">
          <select className="form-input" value={form.sync_frequency} onChange={e => update("sync_frequency", e.target.value)}>
            {SYNC_FREQUENCIES.map(f => <option key={f.value} value={f.value}>{f.label}</option>)}
          </select>
        </Field>
        <button type="button" className="btn btn-sm" disabled={testing || !form.url.trim() || !form.itemtypes.length}
                onClick={() => test(read ? mapping : (connection?.mapping || null), scale)}>
          <Icons.Play size={11}/> {testing ? "Reading GLPI…" : read ? "Test again" : "Test and read the columns"}
        </button>
      </div>
      {read && (
        <>
          <div className="form-help">
            Connected. {Object.entries(read.totals).map(([t, n]) => `${n} ${labelOf(GLPI_ITEMTYPES, t).toLowerCase()}`).join(", ")}.
            Check which GLPI column holds what: a custom field (Fields plugin) can hold the criticality.
          </div>
          <ColumnMapping columns={read.columns} mapping={mapping} onChange={changeColumn} byLabel/>
          {mapping?.criticality && <ScaleChoice scale={scale} onChange={(value) => { setScale(value); test(mapping, value); }}/>}
          <PreviewItems rows={read.preview}/>
        </>
      )}
      {stored && <button type="button" className="btn btn-sm" style={{alignSelf: "flex-start"}} onClick={forget}>
        <Icons.Trash size={11}/> Disconnect GLPI
      </button>}
    </Modal>
  );
}

// ── Suggestions ────────────────────────────────────────────────────────────

const SUGGESTION_TABS = [
  ["pending", "To review"], ["applied", "Applied"], ["rejected", "Turned down"], ["overridden", "Your value wins"],
];

/** What v0cday suggests from scans, devices and accounts, and the person's
 * decisions: a criticality of 4 or 5 waits here until accepted. */
function SuggestionsCard({ editable, onChanged }) {
  const [items, setItems] = useState(null);
  const [tab, setTab] = useState("pending");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try { setItems((await businessContextApi.suggestions()).items); setError(""); }
    catch (e) { setError(e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const run = async (action) => {
    setBusy(true); setError(""); setMessage("");
    try { setMessage(await action()); await load(); await onChanged?.(); }
    catch (e) { setError(e.message); }
    finally { setBusy(false); }
  };
  const refresh = () => run(async () => refreshText(await businessContextApi.refreshSuggestions()));
  const decide = (decision, list) => run(async () => {
    const r = await businessContextApi.decide(decision, subjectsOf(list));
    const what = decision === "accept" ? "accepted" : "turned down";
    const findings = r.findings_updated ? ` ${r.findings_updated} open finding${r.findings_updated > 1 ? "s" : ""} changed priority.` : "";
    return `${r.updated} suggestion${r.updated > 1 ? "s" : ""} ${what}.${findings}`;
  });

  if (items === null) return error ? <div style={{color: "var(--err)", fontSize: 13, marginBottom: 16}}>{error}</div> : null;
  const groups = groupSuggestions(items);
  const shown = groups[tab] || [];
  return (
    <div className="card" style={{marginBottom: 16}}>
      <div className="card-head" style={{display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12}}>
        <div>
          <div className="card-title">Suggestions
            {groups.pending.length > 0 && <span className="tag brand" style={{height: 20, fontSize: 11, marginLeft: 8}}>{groups.pending.length} to review</span>}
          </div>
          <div style={{fontSize: 12, color: "var(--text-3)", marginTop: 2}}>
            Read from scans (open ports, names), the device inventory and the directory. Criticality 4–5 waits for you; the rest applies at once.
          </div>
        </div>
        <div style={{display: "flex", gap: 8}}>
          {editable && tab === "pending" && groups.pending.length > 1 && (
            <button className="btn btn-sm" disabled={busy} onClick={() => decide("accept", groups.pending)}><Icons.Check size={11}/> Accept all</button>
          )}
          {editable && <button className="btn btn-sm" disabled={busy} onClick={refresh}><Icons.Refresh size={11} className={busy ? "spin" : ""}/> Read again</button>}
        </div>
      </div>
      <div style={{padding: "10px 16px 0"}}><div className="tabs">
        {SUGGESTION_TABS.filter(([key]) => key !== "overridden" || groups.overridden.length).map(([key, label]) => (
          <button key={key} className={`tab ${tab === key ? "active" : ""}`} onClick={() => setTab(key)}>
            {label} <span className="badge">{groups[key].length}</span>
          </button>
        ))}
      </div></div>
      {(message || error) && (
        <div style={{padding: "10px 16px 0", fontSize: 12.5, color: error ? "var(--err)" : "var(--text-1)"}}>{error || message}</div>
      )}
      <div className="card-body flush">
        {shown.length === 0
          ? <div className="empty" style={{padding: 22}}>{
              tab === "pending" ? (items.length ? "Nothing to review." : "No suggestion yet: scans with open ports, an Intune inventory or an Entra directory bring them.")
                                : "None."}</div>
          : (
            <table className="tbl">
              <thead><tr><th>Subject</th><th style={{width: 230}}>Suggested</th><th>Why</th><th style={{width: 170}}></th></tr></thead>
              <tbody>
                {shown.map(item => (
                  <tr key={`${item.kind}-${item.id}`}>
                    <td>
                      <div style={{color: "var(--text-0)", fontWeight: 500}}>{item.name}</div>
                      <div className="muted" style={{fontSize: 11.5}}>{KIND_TITLES[item.kind]}</div>
                    </td>
                    <td>{proposalText(item)}</td>
                    <td style={{fontSize: 12.5, color: "var(--text-2)"}}>
                      {item.reasons.map(r => <div key={r}>{r}</div>)}
                    </td>
                    <td style={{textAlign: "right", whiteSpace: "nowrap"}}>
                      {editable && item.status !== "validated" && (
                        <button className="btn btn-sm btn-primary" disabled={busy} onClick={() => decide("accept", [item])}><Icons.Check size={11}/> Accept</button>
                      )}
                      {editable && item.status !== "rejected" && (
                        <button className="btn btn-sm" style={{marginLeft: 6}} disabled={busy} onClick={() => decide("reject", [item])}><Icons.X size={11}/> {item.status === "validated" ? "Withdraw" : "Reject"}</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
      </div>
    </div>
  );
}

// ── Reminder ───────────────────────────────────────────────────────────────

/** Shown on the dashboard while the client's set-up was neither done nor
 * skipped, then while suggestions wait for a person. */
export function SetupReminder({ open }) {
  const [profile, setProfile] = useState(null);
  const [pending, setPending] = useState(0);
  useEffect(() => {
    if (!canEdit()) return;
    businessContextApi.profile().then(setProfile).catch(() => {});
    businessContextApi.suggestions().then(r => setPending(r.pending)).catch(() => {});
  }, []);
  if (!canEdit() || !profile) return null;
  const setup = profile.onboarding === "pending";
  if (!setup && !pending) return null;
  const later = async () => {
    try { setProfile(await businessContextApi.setProfile({ onboarding: "skipped" })); } catch {}
  };
  return (
    <div className="card" style={{display: "flex", alignItems: "center", gap: 14, padding: "14px 18px", marginBottom: 16,
                                  borderColor: "var(--brand-line)", background: "var(--brand-soft)"}}>
      <Icons.Target size={18} color="var(--brand)"/>
      <div style={{flex: 1}}>
        <div style={{fontWeight: 600, color: "var(--text-0)", fontSize: 13.5}}>
          {setup ? "Set up this client's business context" : `${pending} criticality suggestion${pending > 1 ? "s" : ""} to review`}
        </div>
        <div style={{fontSize: 12.5, color: "var(--text-2)"}}>
          {setup ? "CMDB or not, critical services, network zones: two minutes so findings get the right priority."
                 : "Domain controllers, servers, administrators… found by v0cday: their findings move up once you accept."}
        </div>
      </div>
      {setup && <button className="btn btn-sm" onClick={later}>Not now</button>}
      <button className="btn btn-sm btn-primary" onClick={open}>{setup ? "Set up" : "Review"}</button>
    </div>
  );
}
