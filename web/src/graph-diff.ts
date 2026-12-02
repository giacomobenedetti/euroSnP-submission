export type Fact = { fact_id: string; predicate: string; arguments: string[] };

export function termKey(predicate: string, args: string[]) {
  return JSON.stringify([predicate, args]);
}

export function canonicalRule(rule: string) {
  // Known Graphviz substitution in the archived MulVal output, not a general
  // replacement of text inside arbitrary rule identifiers.
  return ({ R_A2_diamondIGIN: "R_A2_ORIGIN", R_A2_diamondIGIN_REVIEW: "R_A2_ORIGIN_REVIEW", R_A2_WdiamondKFLOW_RUN_EDGE: "R_A2_WORKFLOW_RUN_EDGE" } as Record<string, string>)[rule] ?? rule;
}

export function factDisabled(fact: Fact | undefined, mitigations: Set<string>, removed = new Set<string>()) {
  if (!fact) return false;
  if (removed.has(fact.fact_id)) return true;
  if (mitigations.has("validate_artifact") && fact.predicate === "validation_status" && fact.arguments.at(-1) === "absent") return true;
  if (mitigations.has("least_privilege") && fact.predicate === "effective_permission" && fact.arguments[2] === "write") return true;
  if (mitigations.has("bind_workflow_run") && fact.predicate === "workflow_run_selects") return true;
  return mitigations.has("protect_artifact") && fact.predicate === "artifact_content_control";
}

export function deriveActiveNodes(nodes: any[], edges: any[], mitigations: Set<string>, removed = new Set<string>()) {
  const incoming = new Map<any, any[]>();
  edges.forEach((edge: any) => incoming.set(edge.to, [...(incoming.get(edge.to) ?? []), edge.from]));
  const active = new Set<any>();
  nodes.forEach((node: any) => { if (node._kind === "fact" && !factDisabled(node._fact, mitigations, removed)) active.add(node.id); });
  let changed = true;
  while (changed) {
    changed = false;
    nodes.forEach((node: any) => {
      if (active.has(node.id)) return;
      const premises = incoming.get(node.id) ?? [];
      const derivable = node._kind === "rule"
        ? premises.length > 0 && premises.every((id) => active.has(id))
        : (node._kind === "derived" || node._kind === "goal") && premises.some((id) => active.has(id));
      if (derivable) { active.add(node.id); changed = true; }
    });
  }
  return active;
}

export type DiffNode = { key: string; title: string; detail: string; kind: string; reason?: string; location?: string };
// Canonical decoded terms, not transient MulVal numeric IDs, identify nodes.
export function diffNodes(before: DiffNode[], after: DiffNode[]) {
  const left = new Map(before.map(node => [node.key, node]));
  const right = new Map(after.map(node => [node.key, node]));
  return {
    removed: [...left.values()].filter(node => !right.has(node.key)),
    added: [...right.values()].filter(node => !left.has(node.key)),
    retained: [...right.values()].filter(node => left.has(node.key)),
  };
}
