/** Source observations only. Platform conclusions are derived by MulVal. */
import actions
import codeql.actions.ast.internal.Yaml

from string kind, string file, string job, int stepIndex, string key, string value,
  YamlValue evidence, int containerStart, int containerEnd
where
  exists(Workflow workflow, YamlMapping root |
    root.getLocation() = workflow.getLocation() and
    file = workflow.getLocation().getFile().getRelativePath() and job = "" and stepIndex = -1 and
    containerStart = root.getLocation().getStartLine() and containerEnd = root.getLocation().getEndLine() and
    (
      kind = "workflow_field" and evidence = root.lookup(key) and
      value = evidence.(YamlScalar).getValue()
      or
      kind = "workflow_run" and
      exists(YamlValue option |
        option = root.lookup("on").(YamlMapping).lookup("workflow_run").(YamlMapping).lookup(key) and
        (evidence = option.(YamlScalar) or evidence = option.(YamlSequence).getElement(_)) and
        value = evidence.(YamlScalar).getValue()
      )
      or
      kind = "workflow_default" and key = "working-directory" and
      evidence = root.lookup("defaults").(YamlMapping).lookup("run").(YamlMapping).lookup(key) and
      value = evidence.(YamlScalar).getValue()
    )
  )
  or
  exists(LocalJob local, YamlMapping mapping |
    mapping.getLocation() = local.getLocation() and
    file = local.getLocation().getFile().getRelativePath() and job = local.getId() and stepIndex = -1 and
    containerStart = mapping.getLocation().getStartLine() and containerEnd = mapping.getLocation().getEndLine() and
    (
      kind = "job_field" and evidence = mapping.lookup(key) and value = evidence.(YamlScalar).getValue()
      or
      kind = "job_default" and key = "working-directory" and
      evidence = mapping.lookup("defaults").(YamlMapping).lookup("run").(YamlMapping).lookup(key) and
      value = evidence.(YamlScalar).getValue()
    )
  )
  or
  exists(LocalJob local, Step step, YamlMapping mapping |
    local.getStep(stepIndex) = step and mapping.getLocation() = step.getLocation() and
    file = local.getLocation().getFile().getRelativePath() and job = local.getId() and
    containerStart = mapping.getLocation().getStartLine() and containerEnd = mapping.getLocation().getEndLine() and
    (
      kind = "step_field" and evidence = mapping.lookup(key) and value = evidence.(YamlScalar).getValue()
      or
      kind = "step_with" and evidence = mapping.lookup("with").(YamlMapping).lookup(key) and value = evidence.(YamlScalar).getValue()
      or
      kind = "step_env" and evidence = mapping.lookup("env").(YamlMapping).lookup(key) and value = evidence.(YamlScalar).getValue()
    )
  )
select kind, file, job, stepIndex, key, value,
  evidence.getLocation().getStartLine(), evidence.getLocation().getEndLine(), containerStart, containerEnd
