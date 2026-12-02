import { useEffect, useRef, useState } from "react";

export function AnalysisDialog({ onClose, onComplete }: { onClose: () => void; onComplete: (id: string) => Promise<void> }) {
  const [root, setRoot] = useState("");
  const [source, setSource] = useState<"remote" | "local">("remote");
  const [remote, setRemote] = useState("");
  const [repository, setRepository] = useState("");
  const [revision, setRevision] = useState("");
  const [scope, setScope] = useState<"prospective" | "historical">("prospective");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const dialog = useRef<HTMLDialogElement>(null);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; dialog.current?.showModal(); return () => { mounted.current = false; }; }, []);
  async function submit(event: React.FormEvent) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const input = source === "remote" ? { remote, revision, analysis_scope: scope } : { root, repository, revision, analysis_scope: scope };
      const response = await fetch("/api/analyses", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(input) });
      if (!response.ok) {
        if (response.status === 405) throw new Error("This port is running an older or static-only backend. Start the current interface with scripts/start-explorer.sh and open the URL it prints. The default updated interface is http://127.0.0.1:8082/.");
        throw new Error(await response.text());
      }
      const job = await response.json();
      setStatus(`${source === "remote" ? "Resolving the revision and downloading workflow files, then b" : "B"}uilding a CodeQL database, collecting a read-only GitHub platform snapshot and querying MulVal per flow. This can take several minutes…`);
      while (mounted.current) {
        await new Promise(resolve => setTimeout(resolve, 1000));
        if (!mounted.current) return;
        const poll = await fetch(`/api/analyses/${encodeURIComponent(job.id)}`);
        if (!poll.ok) throw new Error(await poll.text());
        const result = await poll.json();
        if (result.status === "failed") throw new Error(result.error);
        if (result.status === "completed") { await onComplete(result.case_id); onClose(); return; }
      }
    } catch (err) { if (mounted.current) { setError(err instanceof Error ? err.message : String(err)); setStatus(""); } }
    finally { if (mounted.current) setBusy(false); }
  }
  return <dialog ref={dialog} className="analysis-dialog" onCancel={event => { if (busy) event.preventDefault(); else onClose(); }}>
    <form onSubmit={submit}>
      <h2>Start a new analysis</h2>
      <p>CodeQL extracts workflow flows, read-only GitHub API calls add platform context, and MulVal explains each flow. One case is created per CodeQL flow. Repository code and workflows are never executed.</p>
      <label>Repository source<select value={source} onChange={e => { setSource(e.target.value as "remote" | "local"); setRevision(""); setError(""); }} disabled={busy}>
        <option value="remote">Remote GitHub repository</option><option value="local">Local working tree</option>
      </select></label>
      {source === "remote" ? <>
        <label>GitHub repository<input autoFocus required value={remote} onChange={e => setRemote(e.target.value)} placeholder="https://github.com/owner/repository or owner/repository" disabled={busy} /></label>
        <label>Branch, tag or commit (optional)<input value={revision} onChange={e => setRevision(e.target.value)} placeholder="Default branch HEAD; resolved to a pinned commit" disabled={busy} /></label>
        <p className="simulation-note">Public GitHub repositories only. Downloads YAML workflow files at the resolved commit and records their hashes. No clone, checkout, install, or workflow execution. GitHub API rate limits apply.</p>
      </> : <>
        <label>Absolute repository path<input required value={root} onChange={e => setRoot(e.target.value)} placeholder="/Users/you/projects/repository" disabled={busy} /></label>
        <label>Repository identity<input required value={repository} onChange={e => setRepository(e.target.value)} placeholder="owner/repository (used for read-only GitHub API context)" disabled={busy} /></label>
        <label>Revision label (optional)<input value={revision} onChange={e => setRevision(e.target.value)} placeholder="Defaults to local Git HEAD; working-tree changes are included" disabled={busy} /></label>
      </>}
      <label>Platform context scope<select value={scope} onChange={e => setScope(e.target.value as "prospective" | "historical")} disabled={busy}>
        <option value="prospective">Prospective: current settings apply to source matching the default branch</option>
        <option value="historical">Historical: current settings never become premises for this revision</option>
      </select></label>
      <p className="simulation-note">Requires the pinned CodeQL CLI under .cache/, an authenticated GitHub CLI (gh, GET requests only), Docker and the pinned MulVal image. Existing analyses are preserved. A context explanation is not an exploit proof, and no flow is not a safety verdict.</p>
      {status && <p role="status">{status}</p>}
      {error && <p role="alert" className="form-error">{error}</p>}
      <div className="dialog-actions"><button type="button" className="tool-button" onClick={onClose} disabled={busy}>Cancel</button><button className="tool-button active" disabled={busy}>{busy ? "Analysis running…" : "Start analysis"}</button></div>
    </form>
  </dialog>;
}
