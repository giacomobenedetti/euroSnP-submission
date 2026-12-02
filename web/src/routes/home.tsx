import { useEffect, useMemo, useRef, useState } from "react";
import { DataSet } from "vis-data";
// vis-network ships the DOT parser without complete TypeScript declarations.
// @ts-ignore
import { Network, parseDOTNetwork } from "vis-network";
import { AnalysisDialog } from "../analysis-dialog";
import { EvidenceBrowser, type EvidenceFact, type Diagnostic } from "../evidence-browser";
import { CaseBrowser, OutcomeCard, caseTitle, orderCases, outcome, type CaseSummary } from "../case-browser";
import { DeleteAnalysisDialog } from "../delete-analysis-dialog";
import { WorkflowBrowser } from "../workflow-browser";
import { factDisabled, deriveActiveNodes, diffNodes, termKey, canonicalRule, type DiffNode } from "../graph-diff";

type EvidenceSource = { file?: string; start_line?: number; end_line?: number; yaml_path?: string; snippet_hash?: string };
type Evidence = { kind: string; producer_id?: string; detail?: string; source?: EvidenceSource };
type ManifestFact = { fact_id: string; predicate: string; arguments: string[]; evidence: Evidence[] };
type Manifest = { schema_version: string; model_version: string; rules_version: string; symbols: Record<string, string>; facts: ManifestFact[] };
type Analysis = { dot: string; manifest: Manifest; goal: string; case: CaseSummary; summary?: string; evidence_facts?: EvidenceFact[]; diagnostics?: Diagnostic[] };
type Mode = "explanation" | "mulval";
type Selected = {
  id: string | number; title: string; subtitle?: string; rawLabel: string; kind: string; meaning?: string;
  fact?: ManifestFact; rule?: string; rules?: string[]; supportingFacts?: ManifestFact[];
  active?: boolean; blockedFacts?: ManifestFact[];
};

type Mitigation = { id: string; label: string; description: string };

const mitigationOptions: Mitigation[] = [
  { id: "validate_artifact", label: "Withhold the absent-validation premise", description: "Remove this premise from the existing proof. Does not add or establish effective validation." },
  { id: "least_privilege", label: "Make the consumer token read-only", description: "Remove write-capable GitHub token permissions from the consumer job." },
  { id: "bind_workflow_run", label: "Remove the workflow_run handoff", description: "Stop the privileged consumer from selecting the untrusted producer run." },
  { id: "protect_artifact", label: "Prevent attacker-controlled artifacts", description: "Remove the condition that lets the producer emit attacker-chosen bytes." },
];

const colors: Record<string, { background: string; border: string; font: string }> = {
  goal: { background: "#3f0d1d", border: "#fb7185", font: "#fecdd3" },
  control: { background: "#3b1d08", border: "#fb923c", font: "#fed7aa" },
  correlation: { background: "#172554", border: "#60a5fa", font: "#bfdbfe" },
  boundary: { background: "#2e1065", border: "#a78bfa", font: "#ddd6fe" },
  execution: { background: "#3b0a20", border: "#f472b6", font: "#fbcfe8" },
  permission: { background: "#164e3c", border: "#34d399", font: "#a7f3d0" },
  unresolved: { background: "#422006", border: "#fbbf24", font: "#fde68a" },
  inactive: { background: "#111827", border: "#475569", font: "#64748b" },
  rule: { background: "#2e1065", border: "#a78bfa", font: "#ddd6fe" },
  fact: { background: "#082f49", border: "#38bdf8", font: "#bae6fd" },
  derived: { background: "#052e2b", border: "#2dd4bf", font: "#99f6e4" },
};

function decodeLabel(label: string, symbols: Record<string, string>) {
  return label.replace(/mv_[0-9a-f]{20}/g, (symbol) => symbols[symbol] ?? symbol);
}

function normalizedTerm(label: string) {
  return label.replace(/^\d+:/, "").replace(/:[01]$/, "");
}

function splitArguments(value: string) {
  const result: string[] = [];
  let current = "";
  let quote = "";
  let depth = 0;
  for (const character of value) {
    if ((character === "'" || character === '"') && (!quote || quote === character)) {
      quote = quote ? "" : character;
      current += character;
    } else if (!quote && character === "(") {
      depth += 1;
      current += character;
    } else if (!quote && character === ")") {
      depth -= 1;
      current += character;
    } else if (!quote && depth === 0 && character === ",") {
      result.push(current.trim().replace(/^['"]|['"]$/g, ""));
      current = "";
    } else {
      current += character;
    }
  }
  if (current) result.push(current.trim().replace(/^['"]|['"]$/g, ""));
  return result;
}

function parseTerm(label: string) {
  const term = normalizedTerm(label);
  const match = term.match(/^([a-z][a-z0-9_]*)\((.*)\)$/);
  return match ? { predicate: match[1], args: splitArguments(match[2]) } : undefined;
}

function classify(label: string, manifest: Manifest) {
  const decoded = decodeLabel(label, manifest.symbols);
  const term = normalizedTerm(decoded);
  // MulVAL/Graphviz versions may rewrite substrings such as "OR" in rule IDs;
  // the stable discriminator is the RULE envelope, not the identifier alphabet.
  const rule = term.match(/RULE\s+\d+\s+\(([^)]+)\)/)?.[1];
  if (rule) return { kind: "rule", decoded, rule: canonicalRule(rule), identity: "rule" };
  if (/a\d+_(reachable|blocked|unresolved)_exists/.test(term) || /^(platform_explanation|context_goal)\(/.test(term)) return { kind: "goal", decoded };
  // Parse before decoding: a symbol's value can itself contain commas or quotes.
  const rawTerm = parseTerm(label);
  const parsed = rawTerm ? { predicate: rawTerm.predicate, args: rawTerm.args.map(arg => manifest.symbols[arg] ?? arg) } : undefined;
  const fact = parsed
    ? manifest.facts.find((candidate) => candidate.predicate === parsed.predicate && candidate.arguments.length === parsed.args.length && candidate.arguments.every((argument, index) => argument === parsed.args[index]))
    : undefined;
  return { kind: fact ? "fact" : "derived", decoded, fact, identity: parsed ? termKey(parsed.predicate, parsed.args) : term };
}

function humanize(value: string) {
  return value.replace(/_/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function escapeLabelMarkup(value: string) {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function shortEntity(value = "") {
  const clean = value.replace(/^['"]|['"]$/g, "");
  if (clean.startsWith("workflow:")) return clean.slice("workflow:".length).split("/").pop()?.replace(/\.ya?ml$/, "").replace(/_/g, " ") ?? clean;
  if (clean.startsWith("artifact-symbol:")) return clean.split(":").pop() ?? clean;
  if (/^(job|step|attacker|repo):/.test(clean)) return clean.split(":").pop() ?? clean;
  return clean.replace(/_/g, " ");
}

function sourceLocation(facts: ManifestFact[], preferredPredicates: string[] = []) {
  const ordered = [...preferredPredicates.flatMap((predicate) => facts.filter((fact) => fact.predicate === predicate)), ...facts];
  for (const fact of ordered) {
    for (const evidence of fact.evidence) {
      if (!evidence.source?.file) continue;
      const file = evidence.source.file.split("/").pop() ?? evidence.source.file;
      const start = evidence.source.start_line;
      const end = evidence.source.end_line;
      return `${file}${start ? `:${start}${end && end !== start ? `–${end}` : ""}` : ""}`;
    }
  }
  return "";
}

function executionCue(value = "") {
  if (value.includes("javascript_require")) return "github-script require()";
  if (value.includes("pnpm")) return "pnpm install lifecycle";
  if (value.includes("npm")) return "npm lifecycle";
  return humanize(value.replace(/:/g, " "));
}

function explanationCopy(label: string, supportingFacts: ManifestFact[] = [], repository = "") {
  const parsed = parseTerm(label);
  if (!parsed) {
    if (/a\d+_reachable_exists/.test(normalizedTerm(label))) return { title: "Artifact-poisoning path is reachable", subtitle: "A2 attack goal", category: "goal", meaning: "MulVAL found a complete derivation from repository facts to the modeled attack goal." };
    if (/a\d+_blocked_exists/.test(normalizedTerm(label))) return { title: "Artifact-poisoning path is blocked", subtitle: "A2 attack goal", category: "goal", meaning: "MulVAL found the modeled path but a required condition is explicitly blocked." };
    return { title: normalizedTerm(label), category: "derived", meaning: "A state derived by MulVAL." };
  }
  const a = parsed.args;
  switch (parsed.predicate) {
    case "platform_explanation":
      return { title: "Context explanation for a CodeQL flow", subtitle: `${repository || "Repository"} · CodeQL + platform context`, category: "goal", meaning: "MulVAL assembled the workflow-source and GitHub platform evidence around this potential CodeQL flow. It is not a confirmed exploit: runtime requirements that could not be established remain explicit leaves, never assumed true." };
    case "context_goal":
      return { title: `Flow context: ${humanize(a[0] ?? "")}`, subtitle: `${repository || "Repository"} · CodeQL + platform context`, category: "goal", meaning: "Derived from the collected requirement states for this flow. Supported means every modeled requirement holds; it is still not a confirmed exploit." };
    case "candidate_artifact_handoff":
      return { title: "Artifact may be handed between workflows", subtitle: `${shortEntity(a[1])} → ${shortEntity(a[2])}`, category: "correlation", meaning: "A producer job's uploaded artifact name matches what the consumer downloads. This is a candidate handoff, not an observed download." };
    case "pr_definition_candidate":
      return { title: "Producer can run on pull-request code", subtitle: shortEntity(a[1]), category: "control", meaning: "The producer workflow is triggered by pull-request events, so its definition and outputs may be influenced by the PR author." };
    case "consumer_base_context":
      return { title: "Consumer runs in the base-repository context", subtitle: "workflow_run / privileged event", category: "correlation", meaning: "The consuming job runs with the base repository's context rather than the fork's." };
    case "potential_privilege_boundary":
      return { title: "Potential privilege boundary crossing", subtitle: shortEntity(a[1]), category: "privilege", meaning: "A PR-influenced producer feeds a base-context consumer that declares write scopes. Declared scopes are not proof of effective authority." };
    case "credential_context":
      return { title: `Credential context: ${humanize(a[1] ?? "")}`, subtitle: "declared, not observed", category: "privilege", meaning: "What the source declares about tokens and secrets near the sink. Declarations are not observed historical authority." };
    case "exact_run_candidate":
    case "searched_run_candidate":
      return { title: parsed.predicate === "exact_run_candidate" ? "Download bound to the triggering run" : "Download selects a run by search", subtitle: `${shortEntity(a[1])} · ${shortEntity(a[2])}`, category: "correlation", meaning: "How the consumer selects which run's artifact to download, as declared in the workflow source." };
    case "overlay_condition":
      return { title: `Extraction overlay: ${humanize(a[1] ?? "")}`, subtitle: "download destination vs. later use", category: "unresolved", meaning: "Whether extracted artifact files can overwrite files later used by the job. Unresolved unless a bounded relation was established." };
    case "a2_reachable_exists":
      return { title: "Attacker code runs with a write-capable token", subtitle: `${repository || "Repository"} · artifact-poisoning goal`, category: "goal", meaning: "MulVAL found a complete path from an untrusted contribution to code execution in a privileged consumer job." };
    case "a2_blocked_exists":
      return { title: "Artifact-poisoning path is blocked", subtitle: "A2 attack goal", category: "goal", meaning: "MulVAL found the modeled path but a required condition is explicitly blocked." };
    case "a2_unresolved_exists":
      return { title: "Attack path cannot yet be decided", subtitle: `${repository || "Repository"} · unresolved A2 candidate`, category: "unresolved", meaning: "The model found a plausible cross-workflow chain, but at least one required proof obligation remains unresolved." };
    case "producer_attacker_controlled":
      return { title: "Untrusted PR controls the uploaded artifact", subtitle: `${shortEntity(a[3])} · ${sourceLocation(supportingFacts, ["artifact_content_control", "produces_artifact"]) || shortEntity(a[2])}`, category: "control", meaning: "An external pull-request actor can influence the exact bytes emitted by the producer job." };
    case "artifact_provenance":
      return { title: "Producer uploads the artifact used later", subtitle: `${shortEntity(a[0])} · ${sourceLocation(supportingFacts, ["produces_artifact"]) || shortEntity(a[2])}`, category: "correlation", meaning: "The artifact consumed later is the artifact emitted by this producer job." };
    case "workflow_run_edge":
      return { title: "workflow_run starts a privileged consumer", subtitle: `${shortEntity(a[0])} → ${shortEntity(a[1])} · ${sourceLocation(supportingFacts, ["workflow_run_selects"])}`, category: "correlation", meaning: "The consumer workflow is automatically started after the untrusted producer completes." };
    case "artifact_crosses_trust_boundary":
      return { title: "Consumer downloads the untrusted artifact", subtitle: `${shortEntity(a[4])} job · ${sourceLocation(supportingFacts, ["consumes_artifact", "cross_run_artifact_binding"])}`, category: "boundary", meaning: "The privileged consumer downloads the same attacker-influenced artifact from the triggering run." };
    case "artifact_reaches_execution":
      return { title: "Downloaded bytes reach a code-execution sink", subtitle: `${executionCue(a[4])} · ${sourceLocation(supportingFacts, ["artifact_sensitive_use"]) || shortEntity(a[3])}`, category: "execution", meaning: "A consumer step interprets content derived from the downloaded artifact as executable code." };
    case "job_capability":
      if (a[1] === "secret") return { title: `Consumer job receives the ${a[2]} secret`, subtitle: `${shortEntity(a[0])} job · ${sourceLocation(supportingFacts, ["secret_availability"])}`, category: "permission", meaning: "The workflow explicitly references this repository secret in the same consumer job. Static analysis does not establish whether it is configured or what authority it carries." };
      return { title: `Consumer grants ${humanize(a[2] ?? "repository")} write access`, subtitle: `${shortEntity(a[0])} job · ${sourceLocation(supportingFacts, ["effective_permission"])}`, category: "permission", meaning: "The execution job carries a write-capable GitHub token, allowing attacker code to modify repository state." };
    case "privileged_artifact_execution":
      return { title: "Artifact executes without integrity validation", subtitle: `${shortEntity(a[4])} job · ${sourceLocation(supportingFacts, ["validation_status"]) || shortEntity(a[5])}`, category: "execution", meaning: "Artifact-derived code executes in a write-capable job before the artifact is authenticated or validated." };
    case "artifact_use_candidate":
      return { title: "Consumer custom action retrieves the preview artifact", subtitle: `${shortEntity(a[1])} job · ${sourceLocation(supportingFacts, ["custom_action_artifact_use"])}`, category: "boundary", meaning: "The deployment workflow passes the producer artifact name into a custom action, but its internal selection and download behavior are not locally visible." };
    case "privileged_consumer_context":
      return { title: "Consumer can comment and deploy to Firebase", subtitle: `${shortEntity(a[1])} job · ${sourceLocation(supportingFacts, ["effective_permission", "privileged_secret_use"])}`, category: "permission", meaning: "The consumer has pull-request write access and receives a Firebase deployment credential." };
    case "unresolved_custom_action_semantics":
      return { title: "Custom-action behavior is not modeled", subtitle: `${shortEntity(a[1])} · binding, validation, and sink unresolved`, category: "unresolved", meaning: "FRITKOT must inspect the referenced angular/dev-infra actions before MulVAL can prove or refute the A2 attack goal." };
    case "missing_execution_sink":
      return repository.includes("monkeytype")
        ? { title: "No artifact-to-code sink is established", subtitle: `${shortEntity(a[1])} · fixed revision`, category: "unresolved", meaning: "The fix removes the observed github-script interpolation. Under open-world semantics, the missing execution fact prevents a reachable proof but does not by itself prove safety." }
        : { title: "No recognized execution sink is established", subtitle: `${shortEntity(a[1])} · required proof obligation`, category: "unresolved", meaning: "The extracted facts stop before a modeled artifact-to-execution transition, so MulVAL cannot derive the attack goal." };
    case "fixed_path_prefix":
      return { title: "Artifact transfer remains after the fix", subtitle: `${shortEntity(a[0])} · cross-workflow handoff`, category: "boundary", meaning: "The producer, workflow_run edge, artifact binding, and privileged consumer still exist; only the execution transition is no longer established." };
    case "artifact_selects_untrusted_revision":
      return { title: "Artifact-derived PR number selects a checkout", subtitle: `preview.yml:35–42 · post-run observation`, category: "control", meaning: "Inspection after the scan found the read-file output interpolated into gh pr checkout. This observation identifies a modeling gap and was not supplied to MulVAL as an extracted fact." };
    case "unresolved_checkout_execution":
      return { title: "Checkout-to-build execution is not modeled", subtitle: `preview.yml:50–58 · missing semantic transition`, category: "unresolved", meaning: "Dependency installation and a documentation build follow the selected checkout, but the current extractor cannot prove that this transition executes attacker-controlled repository code." };
    case "candidate_path_prefix":
      return { title: "Cross-workflow candidate reaches a privileged checkout", subtitle: `${repository || "Repository"} · established path prefix`, category: "boundary", meaning: "Repository facts establish the producer, exact triggering-run artifact transfer, consumer job, and artifact-derived revision selection. This is only a candidate prefix, not a complete attack proof." };
    case "missing_guard_status":
      return { title: "Maintainer-label guard is not resolved", subtitle: `ready_for_CI.yml:9 · “ready for CI”`, category: "unresolved", meaning: "The producer job has a label condition. The current trigger abstraction does not determine whether this guard prevents or merely delays attacker-controlled synchronization." };
    default:
      return { title: humanize(parsed.predicate), subtitle: parsed.args.slice(0, 2).map(shortEntity).join(" · "), category: "derived", meaning: "A correlation derived by MulVAL from its incoming conditions." };
  }
}

function explanationEdgeLabel(sourceLabel: string, targetLabel: string) {
  const source = parseTerm(sourceLabel)?.predicate;
  const target = parseTerm(targetLabel)?.predicate;
  if (target === "artifact_crosses_trust_boundary") {
    if (source === "producer_attacker_controlled") return "supplies tainted bytes";
    if (source === "artifact_provenance") return "identifies same artifact";
    if (source === "workflow_run_edge") return "starts consumer";
  }
  if (target === "artifact_reaches_execution") return "flows into";
  if (target === "privileged_artifact_execution") {
    if (source === "job_capability") return "grants privilege";
    if (source === "artifact_reaches_execution") return "executes";
    if (source === "artifact_crosses_trust_boundary") return "remains unvalidated";
  }
  if (target === "a2_reachable_exists") return "achieves goal";
  if (target === "platform_explanation" || target === "context_goal") return "explains";
  if (target === "a2_unresolved_exists") return "leaves goal unresolved";
  if (target === "candidate_path_prefix") {
    if (source === "artifact_selects_untrusted_revision") return "selects checkout";
    if (source === "job_capability") return "adds privilege";
    if (source === "artifact_crosses_trust_boundary") return "delivers selector";
    return "establishes prefix";
  }
  if (target === "unresolved_checkout_execution") return "requires sink semantics";
  if (target === "artifact_use_candidate") return source === "workflow_run_edge" ? "starts consumer" : source === "artifact_provenance" ? "names same artifact" : "supplies PR-built content";
  if (target === "unresolved_custom_action_semantics") return source === "privileged_consumer_context" ? "raises impact" : "requires action inspection";
  return "contributes to";
}

function compactLabel(label: string) {
  const term = normalizedTerm(label);
  if (term.startsWith("RULE ")) return term.replace(/^RULE\s+\d+\s+/, "");
  const parsed = parseTerm(term);
  if (!parsed) return term;
  const visible = parsed.args.slice(0, 2).map(shortEntity).join(", ");
  return `${parsed.predicate}(${visible}${parsed.args.length > 2 ? ", …" : ""})`;
}

function uniqueFacts(facts: ManifestFact[]) {
  return [...new Map(facts.map((fact) => [fact.fact_id, fact])).values()];
}

function rawGraph(analysis: Analysis) {
  const parsed = parseDOTNetwork(analysis.dot);
  return { nodes: parsed.nodes.map((node: any) => {
    const info = classify(String(node.label ?? node.id), analysis.manifest);
    const parsedTerm = parseTerm(String(node.label ?? node.id));
    const identity = parsedTerm ? termKey(parsedTerm.predicate, parsedTerm.args.map(arg => analysis.manifest.symbols[arg] ?? arg)) : normalizedTerm(info.decoded);
    return { ...node, _decoded: info.decoded, _identity: identity, _kind: info.kind, _fact: info.fact, _rule: info.rule };
  }), edges: parsed.edges };
}

function diffRecord(node: any, analysis: Analysis, parsedGraph?: ReturnType<typeof rawGraph>): DiffNode {
  const copy = explanationCopy(node._decoded, node._fact ? [node._fact] : [], analysis.case.repository);
  // Rule application numbers and graph IDs are transient. Include the decoded
  // conclusion and premises in rule identity so repeated applications stay distinct.
  const graph = node._kind === "rule" ? parsedGraph ?? rawGraph(analysis) : null;
  const neighbors = graph ? graph.edges.filter((e: any) => e.from === node.id || e.to === node.id).map((e: any) => {
    const neighbor = graph.nodes.find((n: any) => n.id === (e.from === node.id ? e.to : e.from));
    return `${e.from === node.id ? "out" : "in"}:${neighbor?._identity ?? ""}`;
  }).sort() : [];
  return { key: node._kind === "rule" ? JSON.stringify([node._rule, neighbors]) : node._identity,
    title: node._kind === "rule" ? node._rule : copy.title, detail: normalizedTerm(node._decoded), kind: node._kind,
    location: node._fact ? sourceLocation([node._fact]) : undefined };
}

export default function Home() {
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const networkRef = useRef<any>(null);
  const nodesRef = useRef<DataSet<any> | null>(null);
  const edgesRef = useRef<DataSet<any> | null>(null);
  const adjacencyRef = useRef<Map<any, any[]>>(new Map());
  const incomingRef = useRef<Map<any, any[]>>(new Map());
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [cases, setCases] = useState<CaseSummary[]>([]);
  const [activeCase, setActiveCase] = useState("");
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<Selected | null>(null);
  const [direction, setDirection] = useState<"LR" | "UD">("UD");
  const [mode, setMode] = useState<Mode>("explanation");
  const [nodeKinds, setNodeKinds] = useState<Record<string, number>>({});
  const [visibleRuleCount, setVisibleRuleCount] = useState(0);
  const [mitigations, setMitigations] = useState<string[]>([]);
  const [simulationStatus, setSimulationStatus] = useState<"baseline" | "reachable" | "unavailable">("baseline");
  const [disabledFactCount, setDisabledFactCount] = useState(0);
  const [tab, setTab] = useState<"cases" | "graph" | "what-if" | "evidence" | "workflows">("cases");
  // The graph may be built while its canvas is hidden (Cases is the opening
  // tab), so resize and refit whenever the graph becomes visible.
  useEffect(() => {
    if (tab !== "graph") return;
    const frame = requestAnimationFrame(() => { networkRef.current?.redraw(); networkRef.current?.fit({ animation: false }); });
    return () => cancelAnimationFrame(frame);
  }, [tab, activeCase]);
  // Keep the address bar in sync so a case view can be bookmarked or shared.
  useEffect(() => {
    if (!activeCase) return;
    const params = new URLSearchParams({ case: activeCase, tab });
    window.history.replaceState(null, "", `${window.location.pathname}?${params}`);
  }, [activeCase, tab]);
  const [deleteTarget, setDeleteTarget] = useState<CaseSummary | null>(null);
  const [deletedCases, setDeletedCases] = useState<CaseSummary[]>([]);
  const [actionNotice, setActionNotice] = useState("");
  const [restoreBusy, setRestoreBusy] = useState(false);
  const [showNewAnalysis, setShowNewAnalysis] = useState(false);
  const [removedFacts, setRemovedFacts] = useState<string[]>([]);
  const [comparisonID, setComparisonID] = useState("");
  const [comparison, setComparison] = useState<Analysis | null>(null);
  const [comparisonError, setComparisonError] = useState("");
  const [nodeFilter, setNodeFilter] = useState("");

  async function deleteCase(target: CaseSummary) {
    const response = await fetch(`/api/analyses/${encodeURIComponent(target.id)}`, { method: "DELETE", headers: { "Content-Type": "application/json" } });
    if (!response.ok) throw new Error(await response.text());
    const remaining = cases.filter(c => c.id !== target.id);
    setCases(remaining); setDeletedCases(current => [...current.filter(c => c.id !== target.id), target]);
    setComparisonID(""); setComparison(null);
    if (activeCase === target.id) { setAnalysis(null); setSelected(null); setActiveCase(remaining[0]?.id ?? ""); }
    setActionNotice(`Deleted ${target.repository} from the explorer. Files are retained; use Restore deleted analysis to undo.`);
  }

  async function restoreCase(id: string) {
    setRestoreBusy(true);
    try {
      const response = await fetch(`/api/analyses/${encodeURIComponent(id)}/restore`, { method: "POST", headers: { "Content-Type": "application/json" } });
      if (!response.ok) throw new Error(await response.text());
      const restored: CaseSummary = await response.json();
      setCases(current => [...current.filter(c => c.id !== id), restored]); setDeletedCases(current => current.filter(c => c.id !== id));
      setActiveCase(id); setActionNotice(`Restored ${restored.repository}.`);
    } catch (err) { setActionNotice(`Restore failed: ${String(err)}`); }
    finally { setRestoreBusy(false); }
  }

  async function analysisCompleted(id: string) {
    const response = await fetch("/api/cases");
    if (!response.ok) throw new Error("Analysis completed, but the case menu could not be refreshed.");
    const payload = await response.json(); setCases(payload.cases); setActiveCase(id); setTab("graph");
  }

  async function variantCompleted(id: string) {
    const response = await fetch("/api/cases");
    if (!response.ok) throw new Error("Variant completed, but the case menu could not be refreshed.");
    setCases((await response.json()).cases); setMitigations([]); setRemovedFacts([]); setComparisonID(id); setTab("what-if");
    setActionNotice("Saved a synthetic workflow variant and re-ran Fritkot/MulVal. Comparing the original graph with the variant; no source repository was modified.");
  }

  useEffect(() => {
    setComparison(null); setComparisonError("");
    if (!comparisonID) return;
    const controller = new AbortController();
    fetch(`/api/analysis?case=${encodeURIComponent(comparisonID)}`, { signal: controller.signal })
      .then(async response => { if (!response.ok) throw new Error("Unable to load comparison case"); return response.json(); })
      .then(setComparison).catch(err => { if (err.name !== "AbortError") setComparisonError(String(err)); });
    return () => controller.abort();
  }, [comparisonID]);

  const scenario = useMemo(() => {
    if (!analysis) return null;
    const graph = rawGraph(analysis);
    const before = deriveActiveNodes(graph.nodes, graph.edges, new Set());
    const active = deriveActiveNodes(graph.nodes, graph.edges, new Set(mitigations), new Set(removedFacts));
    const baseline = graph.nodes.filter((node: any) => before.has(node.id));
    const records = baseline.map((node: any) => ({ ...diffRecord(node, analysis, graph), reason: node._kind === "fact" ? "This premise was explicitly withheld by a selected control or individual toggle." : "The remaining premises no longer support this node in the displayed proof." }));
    const otherGraph = comparison ? rawGraph(comparison) : null;
    const after = comparison && otherGraph ? otherGraph.nodes.map((node: any) => diffRecord(node, comparison, otherGraph)) : baseline.filter((node: any) => active.has(node.id)).map((node: any) => diffRecord(node, analysis, graph));
    return { ...diffNodes(comparison ? graph.nodes.map((node: any) => diffRecord(node, analysis, graph)) : records, after), nodeCount: graph.nodes.length,
      facts: uniqueFacts(graph.nodes.flatMap((node: any) => node._fact ? [node._fact] : [])),
      goalSurvives: baseline.some((node: any) => node._kind === "goal" && active.has(node.id)) };
  }, [analysis, mitigations, removedFacts, comparison]);

  useEffect(() => {
    fetch("/api/deleted").then(async response => { if (response.ok) setDeletedCases((await response.json()).cases); }).catch(() => {});
    fetch("/api/cases")
      .then((response) => {
        if (!response.ok) throw new Error(`case listing failed: ${response.status}`);
        return response.json();
      })
      .then((payload: { cases: CaseSummary[] }) => {
        setCases(payload.cases);
        const params = new URLSearchParams(window.location.search);
        const linked = params.get("case");
        const linkedTab = params.get("tab");
        if (linked && payload.cases.some(c => c.id === linked)) setActiveCase(linked);
        else if (payload.cases.length) setActiveCase(orderCases(payload.cases)[0].id);
        if (linkedTab && ["cases", "graph", "what-if", "evidence", "workflows"].includes(linkedTab)) setTab(linkedTab as typeof tab);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)));
  }, []);

  useEffect(() => {
    if (!activeCase) { setAnalysis(null); setSelected(null); setNodeKinds({}); setVisibleRuleCount(0); setMitigations([]); setRemovedFacts([]); setSimulationStatus("baseline"); return; }
    const controller = new AbortController();
    setAnalysis(null);
    setSelected(null);
    setMitigations([]);
    setRemovedFacts([]); setComparisonID(""); setNodeFilter("");
    setSimulationStatus("baseline");
    setError("");
    fetch(`/api/analysis?case=${encodeURIComponent(activeCase)}`, { signal: controller.signal })
      .then((response) => {
        if (!response.ok) throw new Error(`analysis request failed: ${response.status}`);
        return response.json();
      })
      .then(setAnalysis)
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof Error ? err.message : String(err));
      });
    return () => controller.abort();
  }, [activeCase]);

  useEffect(() => {
    if (!analysis || !canvasRef.current) return;
    setSelected(null);
    const parsed = parseDOTNetwork(analysis.dot);
    const rawNodes = parsed.nodes.map((node: any) => {
      const info = classify(String(node.label ?? node.id), analysis.manifest);
      return { ...node, _decoded: info.decoded, _kind: info.kind, _fact: info.fact, _rule: info.rule };
    });
    const rawNodeMap = new Map(rawNodes.map((node: any) => [node.id, node]));
    const rawEdges = parsed.edges.map((edge: any, index: number) => ({ ...edge, id: edge.id ?? `edge-${index}` }));
    const mitigationSet = new Set(mitigations);
    const removedSet = new Set(removedFacts);
    const activeNodes = deriveActiveNodes(rawNodes, rawEdges, mitigationSet, removedSet);
    const goalNode = rawNodes.find((node: any) => node._kind === "goal");
    setSimulationStatus(mitigations.length === 0 && removedFacts.length === 0 ? "baseline" : goalNode && activeNodes.has(goalNode.id) ? "reachable" : "unavailable");
    setDisabledFactCount(rawNodes.filter((node: any) => node._kind === "fact" && factDisabled(node._fact, mitigationSet, removedSet)).length);
    const rawIncoming = new Map<any, any[]>();
    rawEdges.forEach((edge: any) => rawIncoming.set(edge.to, [...(rawIncoming.get(edge.to) ?? []), edge.from]));

    let displayNodes: any[];
    let displayEdges: any[];
    if (mode === "explanation") {
      const retained = new Set(rawNodes.filter((node: any) => node._kind === "derived" || node._kind === "goal").map((node: any) => node.id));
      const edgeKeys = new Set<string>();
      displayEdges = [];
      displayNodes = rawNodes.filter((node: any) => retained.has(node.id)).map((node: any) => {
        const queue = [...(rawIncoming.get(node.id) ?? [])];
        const visited = new Set<any>();
        const supportFacts: ManifestFact[] = [];
        const rules = new Set<string>();
        while (queue.length) {
          const current = queue.shift();
          if (visited.has(current)) continue;
          visited.add(current);
          const source = rawNodeMap.get(current) as any;
          if (!source) continue;
          if (retained.has(current)) {
            const key = `${current}->${node.id}`;
            if (!edgeKeys.has(key)) {
              edgeKeys.add(key);
              displayEdges.push({
                id: `explain-${key}`,
                from: current,
                to: node.id,
                label: explanationEdgeLabel(source._decoded, node._decoded),
                _active: activeNodes.has(current) && activeNodes.has(node.id),
              });
            }
            continue;
          }
          if (source._fact) supportFacts.push(source._fact);
          if (source._rule) rules.add(source._rule);
          queue.push(...(rawIncoming.get(current) ?? []));
        }
        const directFacts = uniqueFacts(supportFacts);
        const copy = explanationCopy(node._decoded, directFacts, analysis.case.repository);
        return {
          ...node,
          label: `<b>${escapeLabelMarkup(copy.title)}</b>${copy.subtitle ? `\n<code>${escapeLabelMarkup(copy.subtitle)}</code>` : ""}`,
          title: copy.meaning,
          shape: node._kind === "goal" ? "diamond" : "box",
          widthConstraint: node._kind === "goal" ? { maximum: 210 } : { minimum: 190, maximum: 235 },
          _title: copy.title, _subtitle: copy.subtitle, _category: copy.category, _meaning: copy.meaning,
          _supportFacts: directFacts, _rules: [...rules], _active: activeNodes.has(node.id),
          _blockedFacts: directFacts.filter((fact) => factDisabled(fact, mitigationSet, removedSet)),
        };
      });
      setNodeKinds({ steps: displayNodes.length, correlations: displayEdges.length });
      setVisibleRuleCount(new Set(displayNodes.flatMap((node: any) => node._rules)).size);
    } else {
      displayNodes = rawNodes.map((node: any) => ({ ...node, label: compactLabel(node._decoded), title: node._decoded, shape: node._kind === "rule" ? "ellipse" : node._kind === "goal" ? "diamond" : "box", _title: compactLabel(node._decoded), _category: node._kind, _active: activeNodes.has(node.id), _blockedFacts: factDisabled(node._fact, mitigationSet, removedSet) && node._fact ? [node._fact] : [] }));
      displayEdges = rawEdges.map((edge: any) => ({ ...edge, _active: activeNodes.has(edge.from) && activeNodes.has(edge.to) }));
      const counts: Record<string, number> = { goal: 0, rule: 0, fact: 0, derived: 0 };
      displayNodes.forEach((node: any) => { counts[node._kind] += 1; });
      setNodeKinds(counts);
      setVisibleRuleCount(counts.rule);
    }

    displayNodes = displayNodes.map((node: any) => {
      const palette = node._active === false ? colors.inactive : colors[node._category] ?? colors.derived;
      return {
        ...node,
        color: { background: palette.background, border: palette.border, highlight: { background: palette.background, border: "#f8fafc" }, hover: { background: palette.background, border: "#67e8f9" } },
        font: mode === "explanation" ? {
          color: palette.font,
          face: "Avenir Next, Segoe UI, sans-serif",
          size: 14,
          multi: "html",
          bold: { color: palette.font, face: "Avenir Next, Segoe UI, sans-serif", size: 15, mod: "bold", vadjust: -2 },
          mono: { color: node._active === false ? "#64748b" : "#cbd5e1", face: "SFMono-Regular, Menlo, Consolas, monospace", size: 10, vadjust: 3 },
        } : { color: palette.font, face: "SFMono-Regular, Menlo, Consolas, monospace", size: 12 },
        margin: mode === "explanation" ? { top: 15, right: 18, bottom: 15, left: 18 } : { top: 11, right: 14, bottom: 11, left: 14 },
        borderWidth: node._kind === "goal" ? 3 : 1.5,
        shapeProperties: { borderRadius: 9 },
        opacity: node._active === false ? .34 : 1,
      };
    });
    displayEdges = displayEdges.map((edge: any) => ({
      ...edge, arrows: "to", color: { color: edge._active === false ? "#334155" : mode === "explanation" ? "#64748b" : "#475569", highlight: "#22d3ee", hover: "#22d3ee" },
      width: mode === "explanation" ? 2 : 1.4,
      font: mode === "explanation" ? { color: edge._active === false ? "#475569" : "#a8b4c5", size: 11, face: "Avenir Next, Segoe UI, sans-serif", align: "middle", background: "#080d17", strokeWidth: 0 } : undefined,
      opacity: edge._active === false ? .24 : 1,
      dashes: edge._active === false,
      smooth: { type: "cubicBezier", forceDirection: direction === "LR" ? "horizontal" : "vertical", roundness: .42 },
    }));

    const adjacency = new Map<any, any[]>();
    const incoming = new Map<any, any[]>();
    displayEdges.forEach((edge: any) => {
      adjacency.set(edge.from, [...(adjacency.get(edge.from) ?? []), edge.to]);
      incoming.set(edge.to, [...(incoming.get(edge.to) ?? []), edge.from]);
    });
    adjacencyRef.current = adjacency;
    incomingRef.current = incoming;
    const nodeSet = new DataSet(displayNodes);
    const edgeSet = new DataSet(displayEdges);
    nodesRef.current = nodeSet;
    edgesRef.current = edgeSet;

    networkRef.current?.destroy();
    const network = new Network(canvasRef.current, { nodes: nodeSet, edges: edgeSet } as any, {
      physics: false,
      layout: { hierarchical: { enabled: true, direction, sortMethod: "directed", levelSeparation: mode === "explanation" ? 310 : direction === "LR" ? 280 : 190, nodeSpacing: direction === "LR" ? 150 : 220, treeSpacing: 230, parentCentralization: true } },
      interaction: { hover: true, selectConnectedEdges: false, navigationButtons: false, keyboard: true },
      edges: { arrows: { to: { enabled: true, scaleFactor: .65 } } },
    });
    networkRef.current = network;
    network.on("click", (params: any) => {
      if (!params.nodes.length) { setSelected(null); clearHighlight(); return; }
      const node = nodeSet.get(params.nodes[0]) as any;
      setSelected({ id: node.id, title: node._title, subtitle: node._subtitle, rawLabel: node._decoded, kind: mode === "explanation" ? node._category : node._kind, meaning: node._meaning, fact: node._fact, rule: node._rule, rules: node._rules, supportingFacts: node._supportFacts, active: node._active, blockedFacts: node._blockedFacts });
      highlight(node.id);
    });
    setTimeout(() => network.fit({ animation: false, maxZoomLevel: mode === "explanation" ? 1 : .9 }), 0);
    return () => network.destroy();
  }, [analysis, direction, mode, mitigations, removedFacts, tab]);

  function connected(start: any, map: Map<any, any[]>) {
    const visited = new Set<any>([start]);
    const queue = [start];
    while (queue.length) {
      const current = queue.shift();
      for (const next of map.get(current) ?? []) if (!visited.has(next)) { visited.add(next); queue.push(next); }
    }
    return visited;
  }

  function highlight(id: any) {
    if (!nodesRef.current || !edgesRef.current) return;
    const involved = new Set([...connected(id, adjacencyRef.current), ...connected(id, incomingRef.current)]);
    nodesRef.current.forEach((node: any) => nodesRef.current?.update({ id: node.id, opacity: involved.has(node.id) ? node._active === false ? .34 : 1 : .1 }));
    edgesRef.current.forEach((edge: any) => {
      const onPath = involved.has(edge.from) && involved.has(edge.to);
      edgesRef.current?.update({ id: edge.id, opacity: onPath ? edge._active === false ? .24 : 1 : .06, width: onPath ? 3 : 1 });
    });
  }

  function clearHighlight() {
    nodesRef.current?.forEach((node: any) => nodesRef.current?.update({ id: node.id, opacity: node._active === false ? .34 : 1 }));
    edgesRef.current?.forEach((edge: any) => edgesRef.current?.update({ id: edge.id, opacity: edge._active === false ? .24 : 1, width: mode === "explanation" ? 2 : 1.4 }));
  }

  const orderedCases = useMemo(() => orderCases(cases), [cases]);
  const activeIndex = orderedCases.findIndex(c => c.id === activeCase);
  const activeCaseInfo = activeIndex >= 0 ? orderedCases[activeIndex] : undefined;
  function openCase(id: string) { setActiveCase(id); if (tab === "cases") setTab("graph"); }
  const evidenceCount = useMemo(() => analysis?.manifest.facts.reduce((sum, fact) => sum + fact.evidence.length, 0) ?? 0, [analysis]);
  if (error) return <main className="error-page"><h1>Unable to load graph</h1><p>{error}</p></main>;
  const evidenceList = selected?.supportingFacts ?? (selected?.fact ? [selected.fact] : []);

  return (
    <main className="app">
      <header className="topbar">
        <div className="brand"><img className="brand-logo" src="/assets/logo.png" alt="FRITKOT logo" /><div><h1>FRITKOT Attack Path Explorer</h1><p>MulVAL reasoning, translated for investigation</p></div></div>
        {cases.length > 0 && <nav className="case-nav" aria-label="Current case">
          <button className={`tool-button ${tab === "cases" ? "active" : ""}`} onClick={() => setTab("cases")}>All cases ({cases.length})</button>
          {activeCaseInfo && <>
            <button className="tool-button icon" aria-label="Previous case" disabled={activeIndex <= 0} onClick={() => openCase(orderedCases[activeIndex - 1].id)}>‹</button>
            <button className="case-crumb" onClick={() => setTab("graph")} title={activeCaseInfo.variant}>
              <span>{activeCaseInfo.repository}</span><strong>{caseTitle(activeCaseInfo)}</strong>
            </button>
            <button className="tool-button icon" aria-label="Next case" disabled={activeIndex < 0 || activeIndex >= orderedCases.length - 1} onClick={() => openCase(orderedCases[activeIndex + 1].id)}>›</button>
            <span className="case-position">{activeIndex + 1} / {orderedCases.length}</span>
          </>}
        </nav>}
        <div className="status">
          <button className="tool-button active" onClick={() => setShowNewAnalysis(true)}>+ New analysis</button>
          <button className="tool-button danger" disabled={!analysis} onClick={() => analysis && setDeleteTarget(analysis.case)}>Delete analysis</button>
          {deletedCases.length > 0 && <select className="restore-picker" aria-label="Restore deleted analysis" value="" disabled={restoreBusy} onChange={e => { if (e.target.value) void restoreCase(e.target.value); }}><option value="">Restore deleted analysis…</option>{deletedCases.map(c => <option key={c.id} value={c.id}>{c.repository} — {c.variant || c.id}</option>)}</select>}
          <span className={`badge ${analysis?.goal ?? ""}`} title={analysis ? outcome(analysis.goal).meaning : undefined}>{analysis ? outcome(analysis.goal).label : cases.length ? "loading" : "no analysis"}</span>
          {simulationStatus !== "baseline" && <span className={`badge simulation-${simulationStatus}`}>what-if {simulationStatus}</span>}
        </div>
      </header>
      <section className="workspace" data-tab={tab}>
        <aside className="panel left-panel">
          {analysis && <OutcomeCard caseInfo={cases.find(c => c.id === analysis.case.id) ?? analysis.case} />}
          <h2>{mode === "explanation" ? "Explanation summary" : analysis?.goal === "unresolved" ? "Candidate model summary" : "MulVAL summary"}</h2>
          <div className="summary-grid">
            {Object.entries(nodeKinds).map(([kind, count]) => <div className="metric" key={kind}><strong>{count}</strong><span>{kind}</span></div>)}
            <div className="metric"><strong>{visibleRuleCount}</strong><span>{analysis?.goal === "unresolved" ? "model links" : "MulVAL rules"}</span></div>
            <div className="metric"><strong>{evidenceCount}</strong><span>evidence refs</span></div>
          </div>
          <div className="legend">
            <h2>{mode === "explanation" ? "Causal meaning" : "Node semantics"}</h2>
            {mode === "explanation" ? <>
              <div className="legend-row"><span className="swatch" style={{ background: colors.control.border }} /><span>Untrusted input or control</span></div>
              <div className="legend-row"><span className="swatch" style={{ background: colors.correlation.border }} /><span>Workflow and artifact link</span></div>
              <div className="legend-row"><span className="swatch" style={{ background: colors.boundary.border }} /><span>Cross-workflow transfer</span></div>
              <div className="legend-row"><span className="swatch" style={{ background: colors.execution.border }} /><span>Execution sink</span></div>
              <div className="legend-row"><span className="swatch" style={{ background: colors.permission.border }} /><span>Write privilege</span></div>
              <div className="legend-row"><span className="swatch" style={{ background: colors.unresolved.border }} /><span>Unresolved proof obligation</span></div>
            </> : <>{(["goal", "rule", "fact", "derived"] as const).map((kind) => <div className="legend-row" key={kind}><span className="swatch" style={{ background: colors[kind].border }} /><span>{kind === "fact" ? "Primitive fact" : kind === "rule" ? "MulVAL rule" : kind === "derived" ? "Derived state" : "Attack goal"}</span></div>)}</>}
          </div>
          <div className="what-if">
            <div className="what-if-heading"><h2>What-if analysis</h2>{mitigations.length > 0 && <button onClick={() => setMitigations([])}>Reset</button>}</div>
            {analysis?.goal !== "reachable" ? <div className="simulation-result unresolved"><strong>No reachable baseline proof</strong><span>Individual-premise projection requires a reachable proof. You can still compare saved cases in the detailed tab.</span></div> : <>
            <div className={`simulation-result ${simulationStatus}`}>
              <strong>{simulationStatus === "baseline" ? "Baseline is reachable" : simulationStatus === "unavailable" ? "Baseline proof no longer supported" : "Path remains reachable"}</strong>
              <span>{simulationStatus === "baseline" ? "Select a control to test it." : `${disabledFactCount} supporting fact${disabledFactCount === 1 ? "" : "s"} removed from this proof.`}</span>
            </div>
            <div className="mitigation-list">
              {mitigationOptions.map((mitigation) => {
                const checked = mitigations.includes(mitigation.id);
                return <label className={`mitigation-option ${checked ? "checked" : ""}`} key={mitigation.id}>
                  <input type="checkbox" checked={checked} onChange={() => setMitigations((current) => checked ? current.filter((id) => id !== mitigation.id) : [...current, mitigation.id])} />
                  <span><strong>{mitigation.label}</strong><small>{mitigation.description}</small></span>
                </label>;
              })}
            </div>
            <p className="simulation-note">Projection over the current MulVAL proof; the baseline graph and repository evidence are not modified.</p>
            </>}
          </div>
          <button className="tool-button" onClick={() => setTab("what-if")}>Inspect node changes →</button>
          <button className="tool-button" onClick={() => setTab("evidence")}>Browse all evidence →</button>
          <p className="help">{analysis?.goal === "unresolved" ? "This candidate graph separates established repository evidence from the proof obligations that prevent a MulVAL conclusion." : mode === "explanation" ? "Each node states what goes wrong and where; labeled arrows preserve the causal attack path. Select a node to inspect the MulVAL rules and repository evidence behind it." : "This is the complete derivation emitted by MulVAL. Compact symbols are decoded through the FRITKOT manifest."}</p>
        </aside>
        <div className="canvas-wrap">
          <div className="toolbar">
            <div className="mode-switch" aria-label="Graph detail level">
              <button className={`tool-button ${tab === "cases" ? "active" : ""}`} aria-pressed={tab === "cases"} onClick={() => setTab("cases")}>Cases</button>
              <button className={`tool-button ${tab === "graph" ? "active" : ""}`} aria-pressed={tab === "graph"} onClick={() => setTab("graph")}>Attack graph</button>
              <button className={`tool-button ${tab === "what-if" ? "active" : ""}`} aria-pressed={tab === "what-if"} onClick={() => setTab("what-if")}>What-if details</button>
              <button className={`tool-button ${tab === "evidence" ? "active" : ""}`} aria-pressed={tab === "evidence"} onClick={() => setTab("evidence")}>Evidence</button>
              <button className={`tool-button ${tab === "workflows" ? "active" : ""}`} aria-pressed={tab === "workflows"} onClick={() => setTab("workflows")}>Workflow YAML</button>
            </div>
            {tab === "graph" && <><div className="mode-switch" aria-label="Graph rendering">
              <button className={`tool-button ${mode === "explanation" ? "active" : ""}`} aria-pressed={mode === "explanation"} onClick={() => setMode("explanation")}>Explanation</button>
              <button className={`tool-button ${mode === "mulval" ? "active" : ""}`} aria-pressed={mode === "mulval"} onClick={() => setMode("mulval")}>{analysis?.goal === "unresolved" ? "Model detail" : "MulVAL detail"}</button>
            </div>
            <span className="toolbar-divider" />
            <button className="tool-button" onClick={() => networkRef.current?.fit({ animation: { duration: 250 } })}>Fit graph</button>
            <button className="tool-button" onClick={() => { clearHighlight(); setSelected(null); networkRef.current?.unselectAll(); }}>Clear path</button>
            <button className="tool-button" onClick={() => setDirection(direction === "LR" ? "UD" : "LR")}>{direction === "LR" ? "Vertical layout" : "Horizontal layout"}</button>
            </>}
          </div>
          {actionNotice && <div className="action-notice" role="status">{actionNotice}<button aria-label="Dismiss notification" onClick={() => setActionNotice("")}>×</button></div>}
          {tab === "cases" && <CaseBrowser cases={cases} activeCase={activeCase} onOpen={id => { setActiveCase(id); setTab("graph"); }} />}
          {!analysis && tab !== "cases" && <div className="loading">{cases.length ? "Loading analysis…" : "No active analyses. Start a new analysis or restore a deleted one."}</div>}
          <div className="canvas" style={{ display: tab === "graph" ? undefined : "none" }} ref={canvasRef} role="img" aria-label={analysis?.goal === "unresolved" ? "Unresolved candidate path from repository scan" : mode === "explanation" ? "Simplified causal attack path derived from MulVAL" : "Complete MulVAL derivation graph"} />
          {tab === "graph" && analysis && scenario?.nodeCount === 0 && <div className="empty-graph"><h2>No MulVal proof was derived</h2><p>{analysis.goal === "no_candidates_in_supported_model" ? "No candidate is established within the supported model." : "Available evidence does not establish a complete reachable or blocked proof."} This does not establish attack absence or repository safety.</p><button className="tool-button active" onClick={() => setTab("evidence")}>Browse extracted evidence</button><p>Open the analysis summary below to inspect the extraction assessment and its limitations.</p></div>}
          {tab === "evidence" && analysis && <EvidenceBrowser key={analysis.case.id} facts={analysis.evidence_facts ?? analysis.manifest.facts.map(f => ({ ...f, id: f.fact_id }))} diagnostics={analysis.diagnostics ?? []} />}
          {analysis && <div style={{ display: tab === "workflows" ? "contents" : "none" }}><WorkflowBrowser key={analysis.case.id} caseID={analysis.case.id} controls={mitigationOptions.filter(control => mitigations.includes(control.id))} options={mitigationOptions} onControlsChange={setMitigations} onComplete={variantCompleted} /></div>}
          {tab === "graph" && analysis?.summary && <details className="analysis-summary"><summary>Analysis summary / limitations</summary><pre>{analysis.summary}</pre></details>}
          {tab === "what-if" && scenario && <section className="what-if-details" aria-label="Detailed what-if comparison">
            <h2>What changes in the attack model?</h2>
            <button className="tool-button active" onClick={() => setTab("workflows")}>Generate or edit configuration &amp; re-analyze</button>
            <p>Inspect exact decoded nodes, not just a changed goal. The baseline and its evidence are never modified.</p>
            <label className="comparison-picker">Compare baseline with<select value={comparisonID} onChange={e => setComparisonID(e.target.value)}>
              <option value="">Current premise-removal projection</option>
              {cases.filter(c => c.id !== activeCase).map(c => <option key={c.id} value={c.id}>{c.repository} — {c.variant || c.id}</option>)}
            </select></label>
            {comparisonError && <p role="alert">{comparisonError}</p>}
            {comparisonID && !comparison && !comparisonError ? <p role="status">Loading comparison…</p> : <>
            <p className="comparison-note">{comparison ? `Saved-case comparison: baseline ${analysis?.goal}; comparison ${comparison.goal}. Changes describe the displayed graphs, not proof of a causal intervention. Candidate graphs are not MulVal proofs. Identities use decoded terms, so cross-repository or renamed entities appear as removed/added.` : `Projection over the existing proof only: ${analysis?.goal !== "reachable" ? "no reachable baseline is available" : scenario.goalSurvives ? "a baseline goal derivation survives" : "the baseline goal is no longer supported"}. No new MulVal run, added derivation, or effective-control proof is implied.`}</p>
            {!comparison && <details open><summary>Individual premise controls</summary>
              <p>Uncheck a premise to withhold it. Restore it by checking again. Existing preset controls remain applied until reset.</p>
              <button className="tool-button" onClick={() => { setRemovedFacts([]); setMitigations([]); }}>Reset all controls</button>
              <div className="premise-list">{scenario.facts.map(fact => <label className="premise-option" key={fact.fact_id}>
                <input type="checkbox" disabled={analysis?.goal !== "reachable"} checked={!removedFacts.includes(fact.fact_id)} onChange={e => setRemovedFacts(current => e.target.checked ? current.filter(id => id !== fact.fact_id) : [...current, fact.fact_id])} />
                <span><strong>{humanize(fact.predicate)}</strong><code>{fact.arguments.join(" · ")}</code><small>{sourceLocation([fact]) || "Modeled premise / assumption"}{factDisabled(fact, new Set(mitigations)) ? " · withheld by preset control" : ""}</small></span>
              </label>)}</div>
              {!scenario.facts.length && <p>No proof premises to toggle. Compare a saved case or start a new analysis.</p>}
            </details>}
            <label className="diff-filter">Filter nodes<input value={nodeFilter} onChange={e => setNodeFilter(e.target.value)} placeholder="Workflow, predicate, rule, goal…" /></label>
            <div className="diff-counts"><span>Added <strong>{scenario.added.length}</strong></span><span>Removed <strong>{scenario.removed.length}</strong></span><span>Retained <strong>{scenario.retained.length}</strong></span></div>
            {(["added", "removed", "retained"] as const).map(change => <details key={change} open={change !== "retained"} className={`diff-group ${change}`}><summary>{humanize(change)} nodes ({scenario[change].length})</summary>
              {!scenario[change].length && <p>{change === "added" && !comparison ? "None: premise-removal projection cannot add facts, controls or derivations. Compare a newly analyzed workflow variant to inspect additions." : "No nodes in this category."}</p>}
              {scenario[change].filter(node => `${node.title} ${node.detail} ${node.location ?? ""}`.toLowerCase().includes(nodeFilter.toLowerCase())).map(node => <article className="diff-node" key={node.key}><small>{node.kind}</small><h3>{node.title}</h3><code>{node.detail}</code>{node.location && <p>Source: {node.location}</p>}{node.reason && <p>{node.reason}</p>}</article>)}
            </details>)}
            </>}
          </section>}
        </div>
        <aside className="panel right-panel" aria-live="polite">
          <h2>{mode === "explanation" ? "Step explanation" : "Evidence inspector"}</h2>
          {!selected && <p className="empty">Select a node to see why it is part of the attack path and which repository facts support it.</p>}
          {selected && <>
            <span className="node-kind">{selected.kind}</span>
            <div className="node-title">{selected.title}</div>
            {selected.subtitle && <div className="node-subtitle">{selected.subtitle}</div>}
            {selected.active === false && <div className="blocked-callout"><strong>Unavailable in this what-if scenario</strong><span>At least one required premise is no longer derivable.</span></div>}
            {selected.meaning && <p className="meaning">{selected.meaning}</p>}
            {selected.blockedFacts && selected.blockedFacts.length > 0 && <div className="detail-section"><h3>Blocked by simulated control</h3>{selected.blockedFacts.map((fact) => <div className="arg blocked-arg" key={fact.fact_id}>{humanize(fact.predicate)}</div>)}</div>}
            {(selected.rules?.length || selected.rule) && <div className="detail-section"><h3>{analysis?.goal === "unresolved" ? "Connected by candidate model" : "Derived by MulVAL"}</h3>{(selected.rules ?? [selected.rule!]).map((rule) => <div className="arg" key={rule}>{rule}</div>)}</div>}
            {selected.fact && mode === "mulval" && <div className="detail-section"><h3>Fact identity</h3><div className="arg">{selected.fact.fact_id}</div><div className="arg">{selected.fact.predicate}</div></div>}
            {evidenceList.length > 0 && <div className="detail-section"><h3>Supporting repository facts</h3>{evidenceList.map((fact) => <div className="support-fact" key={fact.fact_id}>
              <strong>{humanize(fact.predicate)}</strong><div className="support-args">{fact.arguments.map(shortEntity).join(" · ")}</div>
              {fact.evidence.map((evidence, index) => <div className="evidence" key={index}>
                <strong>{evidence.kind}</strong>{evidence.producer_id && <> · <code>{evidence.producer_id}</code></>}
                {evidence.detail && <div>{evidence.detail}</div>}
                {evidence.source?.file && <div><code>{evidence.source.file}:{evidence.source.start_line}{evidence.source.end_line && evidence.source.end_line !== evidence.source.start_line ? `-${evidence.source.end_line}` : ""}</code></div>}
                {evidence.source?.yaml_path && <div><code>{evidence.source.yaml_path}</code></div>}
              </div>)}
            </div>)}</div>}
            <details className="raw-term"><summary>{analysis?.goal === "unresolved" ? "Raw model term" : "Raw MulVAL term"}</summary><code>{normalizedTerm(selected.rawLabel)}</code></details>
          </>}
        </aside>
      </section>
      {showNewAnalysis && <AnalysisDialog onClose={() => setShowNewAnalysis(false)} onComplete={analysisCompleted} />}
      {deleteTarget && <DeleteAnalysisDialog label={`${deleteTarget.repository} — ${deleteTarget.variant || deleteTarget.id} (${deleteTarget.id})`} onClose={() => setDeleteTarget(null)} onDelete={() => deleteCase(deleteTarget)} />}
    </main>
  );
}
