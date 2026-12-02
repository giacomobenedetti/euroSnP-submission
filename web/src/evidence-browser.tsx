import { useMemo, useState } from "react";

type Source = { file?: string; start_line?: number; end_line?: number; yaml_path?: string; snippet_hash?: string };
type Reference = { kind: string; detail?: string; source?: Source; producer_id?: string; profile_id?: string; fact_ids?: string[] };
export type EvidenceFact = { id: string; predicate: string; arguments: string[]; layer?: string; confidence?: string; evidence: Reference[] };
export type Diagnostic = { code: string; severity: string; detail: string; source?: Source };

export function EvidenceBrowser({ facts, diagnostics }: { facts: EvidenceFact[]; diagnostics: Diagnostic[] }) {
  const [search, setSearch] = useState("");
  const [layer, setLayer] = useState("");
  const [predicate, setPredicate] = useState("");
  const [limit, setLimit] = useState(50);
  const layers = useMemo(() => [...new Set(facts.map(f => f.layer || "unclassified"))].sort(), [facts]);
  const predicates = useMemo(() => [...new Set(facts.map(f => f.predicate))].sort(), [facts]);
  const filtered = useMemo(() => facts.filter(f => (!layer || (f.layer || "unclassified") === layer) && (!predicate || f.predicate === predicate) && JSON.stringify(f).toLowerCase().includes(search.toLowerCase())), [facts, search, layer, predicate]);
  return <section className="evidence-browser" aria-label="Repository evidence">
    <h2>Repository evidence</h2>
    <p>All saved input facts, including those outside a proof. Source observations, semantic interpretations and profile assumptions are evidence inputs—not proof that an attack exists or is absent. Go-oracle derived states and goals are excluded.</p>
    <div className="evidence-filters">
      <label>Search evidence<input value={search} onChange={e => { setSearch(e.target.value); setLimit(50); }} placeholder="Workflow, job, predicate, source path or detail…" /></label>
      <label>Fact layer<select value={layer} onChange={e => { setLayer(e.target.value); setLimit(50); }}><option value="">All layers</option>{layers.map(l => <option key={l}>{l}</option>)}</select></label>
      <label>Predicate<select value={predicate} onChange={e => { setPredicate(e.target.value); setLimit(50); }}><option value="">All predicates</option>{predicates.map(p => <option key={p}>{p}</option>)}</select></label>
    </div>
    <p role="status">{filtered.length} matching facts / {facts.length} total · {facts.reduce((sum, f) => sum + (f.evidence?.length || 0), 0)} evidence references</p>
    {diagnostics.length > 0 && <details className="extraction-diagnostics"><summary>Extraction limitations ({diagnostics.length})</summary>{diagnostics.map((d, i) => <article key={i}><strong>{d.code}</strong> · {d.severity}<p>{d.detail}</p>{d.source?.file && <code>{d.source.file}:{d.source.start_line}</code>}</article>)}</details>}
    {!filtered.length && <p>No facts match these filters.</p>}
    {filtered.slice(0, limit).map(fact => <details className="evidence-record" key={fact.id}>
      <summary><strong>{fact.predicate.replaceAll("_", " ")}</strong><span className="evidence-layer">{fact.layer || "unclassified"}</span><span className="fact-arguments">{fact.arguments.join(" · ")}</span></summary>
      <p><strong>Fact ID:</strong> <code>{fact.id}</code></p>
      {fact.confidence && <p><strong>Recorded confidence:</strong> {fact.confidence} (within the stated model/profile)</p>}
      <code>{fact.predicate}({fact.arguments.map(a => JSON.stringify(a)).join(", ")})</code>
      {!fact.evidence?.length && <p>No supporting references were saved for this fact.</p>}
      {fact.evidence?.map((ref, i) => <article className="evidence-reference" key={i}>
        <strong>{ref.kind}</strong>{ref.detail && <p>{ref.detail}</p>}
        {ref.source?.file && <p><strong>Source:</strong> <code>{ref.source.file}:{ref.source.start_line}{ref.source.end_line && ref.source.end_line !== ref.source.start_line ? `–${ref.source.end_line}` : ""}</code></p>}
        {ref.source?.yaml_path && <p><strong>YAML path:</strong> <code>{ref.source.yaml_path}</code></p>}
        {ref.source?.snippet_hash && <p><strong>Snippet hash:</strong> <code>{ref.source.snippet_hash}</code></p>}
        {ref.profile_id && <p><strong>Profile:</strong> <code>{ref.profile_id}</code></p>}
        {ref.producer_id && <p><strong>Producer:</strong> <code>{ref.producer_id}</code></p>}
        {ref.fact_ids?.length ? <p><strong>Supporting fact IDs:</strong> <code>{ref.fact_ids.join(", ")}</code></p> : null}
      </article>)}
    </details>)}
    {filtered.length > limit && <button className="tool-button" onClick={() => setLimit(current => current + 50)}>Show 50 more facts</button>}
  </section>;
}
