import { useEffect, useRef, useState } from "react";

export function DeleteAnalysisDialog({ label, onClose, onDelete }: { label: string; onClose: () => void; onDelete: () => Promise<void> }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => { dialog.current?.showModal(); }, []);
  return <dialog ref={dialog} className="analysis-dialog" aria-labelledby="delete-title" onCancel={event => { if (busy) event.preventDefault(); else onClose(); }}>
    <h2 id="delete-title">Delete this analysis?</h2>
    <p className="delete-target">{label}</p>
    <p>This removes the case from the explorer and comparison menus. Saved reports, workflow snapshots and evidence files are retained for recovery. No repository files are deleted.</p>
    <p>You can undo this using “Restore deleted analysis.”</p>
    {error && <p role="alert" className="form-error">{error}</p>}
    <div className="dialog-actions"><button className="tool-button" disabled={busy} onClick={onClose}>Cancel</button><button className="tool-button danger" disabled={busy} onClick={async () => {
      setBusy(true); setError(""); try { await onDelete(); onClose(); } catch (err) { setError(String(err)); setBusy(false); }
    }}>{busy ? "Deleting…" : "Delete analysis"}</button></div>
  </dialog>;
}
