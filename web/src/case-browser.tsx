import { useMemo, useState } from "react";

export type Requirement = { name: string; state: "holds" | "unknown" | "fails"; reason: string };
export type CaseDetails = {
  engine?: string; revision?: string; scope?: string; run?: string; analyzed_at?: string; flows?: number;
  flow_id?: string; workflow?: string; job?: string; kind?: string; source_line?: number; sink_line?: number;
  state?: string; requirements?: Requirement[];
  snapshot?: SnapshotLabel;
};
/** Dataset labels attached from an evaluation snapshot list (e.g. the paper's sets). */
export type SnapshotLabel = { id: string; set?: string; set_name?: string; set_role?: string; role?: string; advisory?: string; paper_outcome?: string; paired_with?: string };
export type CaseSummary = { id: string; repository: string; advisory?: string; variant?: string; goal: string; details?: CaseDetails };

// Outcome vocabulary shown to people. Context outcomes explain evidence around
// a CodeQL flow; none of them is a confirmed exploit or a safety verdict.
export const OUTCOMES: Record<string, { label: string; short: string; tone: string; meaning: string }> = {
  context_supported: { label: "All requirements hold", short: "Supported", tone: "danger", meaning: "Every modeled requirement is supported by evidence. Still not a confirmed exploit." },
  context_blocked: { label: "Blocked in current context", short: "Blocked", tone: "safe", meaning: "At least one requirement fails in the collected platform context." },
  context_unresolved: { label: "Unresolved", short: "Unresolved", tone: "warn", meaning: "At least one requirement could not be established; it stays open, not assumed." },
  no_candidates_in_supported_model: { label: "No flows found", short: "No flows", tone: "muted", meaning: "No candidate flow in the supported model. Not a safety verdict." },
  reachable: { label: "Reachable (legacy A2)", short: "Reachable", tone: "danger", meaning: "Legacy A2 proof reached the attack goal." },
  blocked: { label: "Blocked (legacy A2)", short: "Blocked", tone: "safe", meaning: "Legacy A2 proof is blocked by a modeled control." },
  unresolved: { label: "Unresolved (legacy A2)", short: "Unresolved", tone: "warn", meaning: "Legacy A2 candidate with open proof obligations." },
};
export function outcome(goal: string) {
  return OUTCOMES[goal] ?? { label: goal, short: goal, tone: "muted", meaning: "" };
}

export const REQUIREMENTS: { name: string; label: string }[] = [
  { name: "current_workflow_alignment", label: "Source aligned" },
  { name: "workflow_enabled", label: "Workflow enabled" },
  { name: "repository_actions_enabled", label: "Actions enabled" },
  { name: "actions_allowed", label: "Actions allowed" },
  { name: "environment_gate", label: "Environment gate" },
  { name: "flow_feasibility", label: "Flow feasible" },
  { name: "effective_sensitive_capability", label: "Effective capability" },
  { name: "goal_effect", label: "Goal effect" },
];
export function requirementLabel(name: string) {
  return REQUIREMENTS.find(r => r.name === name)?.label ?? name.replace(/_/g, " ");
}

const shortRevision = (revision = "") => /^[0-9a-f]{40}$/.test(revision) ? revision.slice(0, 8) : revision;
const fileName = (path = "") => path.split("/").pop() ?? path;

export function caseTitle(c: CaseSummary) {
  const d = c.details;
  if (d?.workflow) return `${fileName(d.workflow)} · ${d.job}`;
  if (d && d.flows === 0) return "No CodeQL flows";
  return c.advisory || c.variant || c.id;
}

const SET_ORDER = ["H", "S", "A"];
const setRank = (c: CaseSummary) => { const i = SET_ORDER.indexOf(c.details?.snapshot?.set ?? ""); return i < 0 ? SET_ORDER.length : i; };
const ROLE_ORDER = ["vulnerable", "vulnerable-only", "fixed", "fixed-partial", "current"];
const roleRank = (c: CaseSummary) => { const i = ROLE_ORDER.indexOf(c.details?.snapshot?.role ?? ""); return i < 0 ? ROLE_ORDER.length : i; };

/** Stable browsing order: dataset set, repository, snapshot role, workflow, job. */
export function orderCases(cases: CaseSummary[]) {
  return [...cases].sort((a, b) =>
    setRank(a) - setRank(b) ||
    a.repository.localeCompare(b.repository, undefined, { sensitivity: "base" }) ||
    roleRank(a) - roleRank(b) ||
    (a.details?.scope ?? "").localeCompare(b.details?.scope ?? "") ||
    (a.details?.run ?? a.id).localeCompare(b.details?.run ?? b.id) ||
    caseTitle(a).localeCompare(caseTitle(b)));
}

function RequirementCells({ requirements }: { requirements?: Requirement[] }) {
  const byName = new Map((requirements ?? []).map(r => [r.name, r]));
  return <>{REQUIREMENTS.map(({ name, label }) => {
    const r = byName.get(name);
    return <span key={name} className={`req-cell ${r?.state ?? "na"}`} title={r ? `${label}: ${r.state} — ${r.reason}` : `${label}: not applicable`}
      aria-label={`${label}: ${r?.state ?? "not applicable"}`}>{r?.state === "holds" ? "✓" : r?.state === "fails" ? "✕" : r ? "?" : "·"}</span>;
  })}</>;
}

export function CaseBrowser({ cases, activeCase, onOpen }: { cases: CaseSummary[]; activeCase: string; onOpen: (id: string) => void }) {
  const [query, setQuery] = useState("");
  const [goals, setGoals] = useState<string[]>([]);
  const [scope, setScope] = useState("");
  const [set, setSet] = useState("");
  const sets = useMemo(() => {
    const result = new Map<string, { name: string; count: number; repos: Set<string> }>();
    cases.forEach(c => { const sn = c.details?.snapshot; if (!sn?.set) return;
      const entry = result.get(sn.set) ?? { name: sn.set_name ?? sn.set, count: 0, repos: new Set<string>() };
      entry.count += 1; entry.repos.add(c.repository); result.set(sn.set, entry); });
    return [...result.entries()].sort((a, b) => SET_ORDER.indexOf(a[0]) - SET_ORDER.indexOf(b[0]));
  }, [cases]);

  const counts = useMemo(() => {
    const result: Record<string, number> = {};
    cases.forEach(c => { result[c.goal] = (result[c.goal] ?? 0) + 1; });
    return result;
  }, [cases]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return orderCases(cases).filter(c => {
      if (set && c.details?.snapshot?.set !== set) return false;
      if (goals.length && !goals.includes(c.goal)) return false;
      if (scope && (c.details?.scope ?? "") !== scope) return false;
      if (!q) return true;
      const d = c.details;
      return [c.repository, c.advisory, c.variant, d?.workflow, d?.job, d?.kind, d?.revision, d?.snapshot?.advisory, d?.snapshot?.id, d?.snapshot?.paper_outcome].some(v => v?.toLowerCase().includes(q));
    });
  }, [cases, query, goals, scope, set]);

  // Requirement coverage across the visible flows: what keeps cases open.
  const coverage = useMemo(() => REQUIREMENTS.map(({ name, label }) => {
    const states = { holds: 0, unknown: 0, fails: 0 };
    filtered.forEach(c => { const r = c.details?.requirements?.find(x => x.name === name); if (r) states[r.state] += 1; });
    return { name, label, ...states, total: states.holds + states.unknown + states.fails };
  }), [filtered]);

  const groups = useMemo(() => {
    const repos = new Map<string, Map<string, CaseSummary[]>>();
    filtered.forEach(c => {
      const snapshot = c.details?.run ?? c.id;
      const repo = repos.get(c.repository) ?? new Map<string, CaseSummary[]>();
      repo.set(snapshot, [...(repo.get(snapshot) ?? []), c]);
      repos.set(c.repository, repo);
    });
    return [...repos.entries()];
  }, [filtered]);

  const scopes = [...new Set(cases.map(c => c.details?.scope).filter(Boolean))] as string[];
  const flowCount = filtered.filter(c => c.details?.workflow).length;

  if (!cases.length) return <section className="case-browser"><h2>Cases</h2><p className="case-browser-intro">No active analyses. Start a new analysis or restore a deleted one.</p></section>;

  return <section className="case-browser" aria-label="Analyzed cases">
    <header className="case-browser-head">
      <div><h2>Cases</h2><p className="case-browser-intro">{cases.length} cases from {new Set(cases.map(c => c.repository)).size} repositories. Each CodeQL flow is one case; outcomes describe evidence around the flow, not confirmed exploits.</p></div>
    </header>

    {sets.length > 0 && <div className="set-tabs" role="group" aria-label="Filter by dataset">
      <button className={`set-tab ${set === "" ? "on" : ""}`} aria-pressed={set === ""} onClick={() => setSet("")}><strong>All</strong><span>{cases.length} cases</span></button>
      {sets.map(([key, info]) => <button key={key} className={`set-tab ${set === key ? "on" : ""}`} aria-pressed={set === key} onClick={() => setSet(set === key ? "" : key)} title={info.name}>
        <strong><span className="set-key">{key}</span> {info.name.split(/[(.:]/)[0].trim()}</strong><span>{info.repos.size} repositories · {info.count} cases</span></button>)}
    </div>}
    <div className="outcome-chips" role="group" aria-label="Filter by outcome">
      {Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([goal, count]) => {
        const o = outcome(goal); const on = goals.includes(goal);
        return <button key={goal} className={`outcome-chip tone-${o.tone} ${on ? "on" : ""}`} aria-pressed={on} title={o.meaning}
          onClick={() => setGoals(current => on ? current.filter(g => g !== goal) : [...current, goal])}>
          <strong>{count}</strong><span>{o.label}</span></button>;
      })}
      {goals.length > 0 && <button className="link-button" onClick={() => setGoals([])}>Clear</button>}
    </div>

    <div className="case-filters">
      <label>Search<input type="search" value={query} onChange={e => setQuery(e.target.value)} placeholder="Repository, workflow, job, revision…" /></label>
      {scopes.length > 0 && <label>Scope<select value={scope} onChange={e => setScope(e.target.value)}>
        <option value="">All scopes</option>{scopes.map(s => <option key={s} value={s}>{s}</option>)}
      </select></label>}
    </div>

    {flowCount > 0 && <details className="coverage" open>
      <summary>Requirement status across {flowCount} visible flow{flowCount === 1 ? "" : "s"}</summary>
      <div className="coverage-grid">
        {coverage.map(r => <div className="coverage-row" key={r.name} title={`${r.holds} hold · ${r.unknown} unknown · ${r.fails} fail`}>
          <span className="coverage-label">{r.label}</span>
          <span className="coverage-bar" aria-label={`${r.label}: ${r.holds} hold, ${r.unknown} unknown, ${r.fails} fail`}>
            {r.total > 0 && <>
              <span className="seg holds" style={{ flexGrow: r.holds }} />
              <span className="seg unknown" style={{ flexGrow: r.unknown }} />
              <span className="seg fails" style={{ flexGrow: r.fails }} />
            </>}
          </span>
          <span className="coverage-count">{r.holds}✓ {r.unknown}? {r.fails}✕</span>
        </div>)}
      </div>
      <p className="coverage-legend"><span className="req-cell holds">✓</span> holds <span className="req-cell unknown">?</span> unknown (open, not assumed) <span className="req-cell fails">✕</span> fails</p>
    </details>}

    {groups.length === 0 && <p className="case-browser-intro">No cases match these filters.</p>}
    {groups.map(([repository, snapshots]) => {
      const repoCases = [...snapshots.values()].flat();
      return <article className="repo-group" key={repository}>
        <header className="repo-head">
          <h3>{repository}</h3>
          <span className="repo-tally">{Object.entries(repoCases.reduce<Record<string, number>>((acc, c) => { acc[c.goal] = (acc[c.goal] ?? 0) + 1; return acc; }, {}))
            .map(([goal, n]) => <span key={goal} className={`tally tone-${outcome(goal).tone}`}>{n} {outcome(goal).short.toLowerCase()}</span>)}</span>
        </header>
        {[...snapshots.entries()].map(([snapshot, items]) => {
          const d = items[0].details;
          return <div className="snapshot" key={snapshot}>
            <div className="snapshot-head">
              {d?.snapshot?.set && <span className="set-key" title={d.snapshot.set_name}>{d.snapshot.set}</span>}
              {d?.snapshot?.role && <span className={`role-tag role-${d.snapshot.role.split("-")[0]}`}>{d.snapshot.role}</span>}
              {d?.snapshot?.advisory && <span className="advisory">{d.snapshot.advisory}</span>}
              {d?.scope && <span className={`scope-tag ${d.scope}`}>{d.scope}</span>}
              {d?.revision && <code title={d.revision}>{shortRevision(d.revision)}</code>}
              {!d && items[0].variant && <span>{items[0].variant}</span>}
              {d?.flows !== undefined && <span>{d.flows} flow{d.flows === 1 ? "" : "s"}</span>}
              {d?.analyzed_at && <span>analyzed {d.analyzed_at.slice(0, 10)}</span>}
              {d?.snapshot?.paper_outcome && <span className="paper-outcome" title="Outcome class reported for this snapshot in the paper's evaluation">Paper: {d.snapshot.paper_outcome}</span>}
            </div>
            <div className="case-rows" role="list">
              <div className="case-row case-row-head" aria-hidden="true">
                <span>Flow</span><span>Outcome</span>
                <span className="req-head">{REQUIREMENTS.map(r => <span key={r.name} title={r.label}>{r.label.split(" ").map(w => w[0]).join("")}</span>)}</span>
              </div>
              {items.map(c => {
                const o = outcome(c.goal); const cd = c.details;
                return <button role="listitem" key={c.id} className={`case-row ${c.id === activeCase ? "active" : ""}`} onClick={() => onOpen(c.id)}>
                  <span className="case-flow">
                    <strong>{caseTitle(c)}</strong>
                    <small>{cd?.workflow ? `${cd.workflow} · lines ${cd.source_line}→${cd.sink_line}${cd.kind ? ` · ${cd.kind.replace(/_/g, " ")}` : ""}` : o.meaning}</small>
                  </span>
                  <span className={`outcome-pill tone-${o.tone}`}>{o.short}</span>
                  <span className="req-cells"><RequirementCells requirements={cd?.requirements} /></span>
                </button>;
              })}
            </div>
          </div>;
        })}
      </article>;
    })}
  </section>;
}

export function OutcomeCard({ caseInfo }: { caseInfo: CaseSummary }) {
  const o = outcome(caseInfo.goal); const d = caseInfo.details;
  return <div className={`outcome-card tone-${o.tone}`}>
    <h2>Outcome</h2>
    <strong className="outcome-title">{o.label}</strong>
    <p>{o.meaning}</p>
    {d && <dl className="outcome-meta">
      {d.snapshot?.set && <><dt>Dataset</dt><dd>{d.snapshot.set} · {d.snapshot.role}{d.snapshot.advisory ? ` · ${d.snapshot.advisory}` : ""}</dd></>}
      {d.snapshot?.paper_outcome && <><dt>Paper</dt><dd>{d.snapshot.paper_outcome}</dd></>}
      {d.scope && <><dt>Scope</dt><dd>{d.scope}</dd></>}
      {d.revision && <><dt>Revision</dt><dd><code title={d.revision}>{shortRevision(d.revision)}</code></dd></>}
      {d.workflow && <><dt>Flow</dt><dd>{fileName(d.workflow)} · {d.job} · L{d.source_line}→L{d.sink_line}</dd></>}
    </dl>}
    {d?.requirements && <ul className="requirement-list">
      {d.requirements.map(r => <li key={r.name} className={r.state}>
        <span className={`req-cell ${r.state}`}>{r.state === "holds" ? "✓" : r.state === "fails" ? "✕" : "?"}</span>
        <span><strong>{requirementLabel(r.name)}</strong><small>{r.reason}</small></span>
      </li>)}
    </ul>}
  </div>;
}
