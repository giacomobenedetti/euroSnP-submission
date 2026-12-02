import { useEffect, useMemo, useRef, useState } from "react";

type WorkflowFile = { path: string; content: string; sha256: string };
type Snapshot = { files: WorkflowFile[]; verified: boolean; reference_only?: boolean; input_digest?: string; revision?: string; message: string };
type Control = { id: string; label: string; description: string };
type Preview = { baseline_digest: string; files: Record<string, string>; results: { control: string; status: string; details: string[] }[]; warnings: string[] };

export function WorkflowBrowser({ caseID, controls, options, onControlsChange, onComplete }: {
  caseID: string;
  controls: Control[];
  options: Control[];
  onControlsChange: (ids: string[]) => void;
  onComplete: (id: string) => Promise<void>;
}) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [selected, setSelected] = useState("");
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [editing, setEditing] = useState(false);
  const [label, setLabel] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    const controller = new AbortController();
    fetch(`/api/analyses/${encodeURIComponent(caseID)}/workflows`, { signal: controller.signal }).then(async response => {
      if (!response.ok) throw new Error(await response.text());
      const data: Snapshot = await response.json(); setSnapshot(data); setSelected(data.files[0]?.path ?? "");
    }).catch(err => { if (err.name !== "AbortError") setError(String(err)); });
    return () => { mounted.current = false; controller.abort(); };
  }, [caseID]);
  const file = snapshot?.files.find(f => f.path === selected);
  const value = file ? drafts[file.path] ?? file.content : "";
  const changes = useMemo(() => snapshot?.files.filter(f => drafts[f.path] !== undefined && drafts[f.path] !== f.content) ?? [], [snapshot, drafts]);
  async function generate() {
    if (!snapshot || changes.length) return;
    setBusy(true); setError(""); setStatus("");
    try {
      const response = await fetch(`/api/analyses/${encodeURIComponent(caseID)}/configuration`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ controls: controls.map(c => c.id), baseline_digest: snapshot.input_digest }) });
      if (!response.ok) throw new Error(await response.text());
      const result: Preview = await response.json();
      if (!mounted.current) return;
      setPreview(result); setDrafts(result.files); setEditing(true);
      const paths = Object.keys(result.files);
      if (paths.length) { setSelected(paths[0]); setLabel("Generated: " + result.results.filter(r => r.status === "generated").map(r => r.control).join(", ").slice(0, 85)); }
    } catch (err) { if (mounted.current) setError(err instanceof Error ? err.message : String(err)); }
    finally { if (mounted.current) setBusy(false); }
  }
  async function runVariant() {
    if (!snapshot) return;
    setBusy(true); setError(""); setStatus("Validating workflow edits and starting Fritkot/MulVal…");
    try {
      const files = Object.fromEntries(changes.map(f => [f.path, drafts[f.path]]));
      const response = await fetch(`/api/analyses/${encodeURIComponent(caseID)}/variants`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ label, baseline_digest: snapshot.input_digest, files }) });
      if (!response.ok) throw new Error(await response.text());
      const job = await response.json();
      while (mounted.current) {
        await new Promise(resolve => setTimeout(resolve, 1000));
        if (!mounted.current) return;
        const poll = await fetch(`/api/analyses/${encodeURIComponent(job.id)}`);
        if (!poll.ok) throw new Error(await poll.text());
        const result = await poll.json();
        if (result.status === "failed") throw new Error(result.error);
        if (result.status === "completed") { setStatus(`Saved variant ${result.case_id}; comparison is available in What-if details.`); await onComplete(result.case_id); return; }
      }
    } catch (err) { if (mounted.current) { setError(err instanceof Error ? err.message : String(err)); setStatus(""); } }
    finally { if (mounted.current) setBusy(false); }
  }
  function download() {
    if (!file) return;
    const url = URL.createObjectURL(new Blob([value], { type: "text/yaml;charset=utf-8" }));
    const link = document.createElement("a"); link.href = url; link.download = file.path.split("/").at(-1)!; link.click(); URL.revokeObjectURL(url);
  }
  return <section className="workflow-browser" aria-label="Workflow YAML and configuration what-if">
    <h2>{snapshot?.reference_only ? "Historical workflow YAML references" : "Analyzed workflow YAML"}</h2>
    <p>{snapshot?.reference_only ? "Inspect or download the pinned source workflows supporting this historical reconstruction. These reference files are not an automatically extracted baseline." : "Inspect the exact input files, or edit an isolated copy and re-run the actual extraction and MulVal reasoning. The original analysis and remote/local repository are never overwritten. Workflows are not executed."}</p>
    {error && <p role="alert" className="form-error">{error}</p>}
    {!snapshot && !error && <p role="status">Loading saved workflow inputs…</p>}
    {snapshot && <>
      <p className="snapshot-message">{snapshot.message}</p>
      {snapshot.revision && <p className="snapshot-revision">Recorded revision: <code>{snapshot.revision}</code></p>}
      {snapshot.verified && file && <>
        {!snapshot.reference_only && <div className="configuration-what-if configuration-generator">
          <h3>Generate configuration from what-if controls</h3>
          <p>Select controls to generate a draft from the verified baseline. Only explicit, supported transformations are applied. Individual proof-premise removals are not translated into YAML.</p>
          {options.map(control => <label className="generation-control" key={control.id}><input type="checkbox" checked={controls.some(c => c.id === control.id)} disabled={busy} onChange={e => onControlsChange(e.target.checked ? [...controls.map(c => c.id), control.id] : controls.filter(c => c.id !== control.id).map(c => c.id))} /><span>{control.label}<small>{control.description}</small></span></label>)}
          <button className="tool-button active" disabled={busy || !controls.length || changes.length > 0} onClick={() => void generate()}>Generate YAML preview</button>
          {changes.length > 0 && <p>Review the draft below, or discard all draft changes before generating another configuration.</p>}
          {preview && <div className="generation-report" aria-label="Generated configuration report">
            <h4>Generation report — not yet re-analyzed</h4>
            {preview.results.map(result => <div key={result.control}><strong>{options.find(c => c.id === result.control)?.label}: {result.status === "manual" ? "manual design required" : result.status}</strong><ul>{result.details.map(detail => <li key={detail}>{detail}</li>)}</ul></div>)}
            {preview.warnings.map(warning => <p key={warning}>{warning}</p>)}
            <p>{Object.keys(preview.files).length} generated file(s). Any subsequent manual edits are included in the new analysis.</p>
          </div>}
        </div>}
        <label className="workflow-picker">Workflow file<select value={selected} onChange={e => setSelected(e.target.value)} disabled={busy}>{snapshot.files.map(f => <option value={f.path} key={f.path}>{f.path}{drafts[f.path] !== undefined && drafts[f.path] !== f.content ? " (edited copy)" : ""}</option>)}</select></label>
        <p className="snapshot-revision">{snapshot.reference_only ? "Pinned reference hash" : "Analyzed file hash"}: <code>{file.sha256}</code></p>
        <div className="workflow-actions">
          {!snapshot.reference_only && <button className="tool-button active" disabled={busy} onClick={() => setEditing(!editing)}>{editing ? "Read-only view" : "Edit a what-if copy"}</button>}
          <button className="tool-button" onClick={download}>Download {drafts[file.path] !== undefined && drafts[file.path] !== file.content ? "edited copy" : "YAML"}</button>
          {changes.length > 0 && <button className="tool-button" disabled={busy} onClick={() => { setDrafts({}); setPreview(null); setStatus(""); }}>Discard all draft changes</button>}
        </div>
        <label className="yaml-editor-label">{editing ? "Editable what-if YAML" : value !== file.content ? "What-if copy (read-only)" : "Workflow YAML (read-only)"}
          <textarea className="yaml-editor" aria-label={editing ? "Editable what-if YAML" : value !== file.content ? "What-if copy (read-only)" : "Workflow YAML (read-only)"} spellCheck={false} wrap="off" readOnly={!editing || busy} value={value} onChange={e => setDrafts(current => ({ ...current, [file.path]: e.target.value }))} />
        </label>
        {changes.length > 0 && <details><summary>Original analyzed YAML for this file</summary><pre className="original-yaml">{file.content}</pre></details>}
        {editing && <div className="configuration-what-if">
          <h3>Configuration what-if analysis</h3>
          <p>Drafts stay in this view until you run, switch analyses or reload. YAML syntax is checked before running; unsupported security semantics can still leave the result unresolved.</p>
          <p>Review every changed file against its original YAML. Re-analysis uses only the resulting YAML, not selected controls or assumed security facts. A generated configuration is not a verified fix.</p>
          <p>{changes.length} changed file{changes.length === 1 ? "" : "s"}: {changes.map(f => f.path).join(", ") || "none yet"}</p>
          <label>Variant name<input value={label} onChange={e => setLabel(e.target.value)} maxLength={100} placeholder="e.g. read-only consumer token" disabled={busy} /></label>
          <button className="tool-button active" disabled={busy || !changes.length || !label.trim()} onClick={() => void runVariant()}>{busy ? "Re-analysis running…" : "Re-analyze configuration and compare"}</button>
          {status && <p role="status">{status}</p>}
        </div>}
      </>}
    </>}
  </section>;
}
