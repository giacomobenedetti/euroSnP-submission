/** Static inputs only; operational policy is collected separately through APIs. */
import actions
import codeql.actions.ast.internal.Yaml

from LocalJob job, string kind, string name, string value, AstNode evidence
where
  kind = "job" and name = "id" and value = job.getId() and evidence = job
  or
  kind = "environment" and name = "name" and
  exists(YamlMapping mapping, YamlValue env, YamlScalar scalar |
    mapping.getLocation() = job.getLocation() and env = mapping.lookup("environment") and
    (scalar = env or scalar = env.(YamlMapping).lookup("name")) and
    value = scalar.getValue()
  ) and evidence = job
  or
  kind = "environment" and name = "absent" and value = "true" and
  exists(YamlMapping mapping |
    mapping.getLocation() = job.getLocation() and not exists(mapping.lookup("environment"))
  ) and evidence = job
  or
  kind = "guard" and name = "job" and
  value = job.getIf().getCondition() and evidence = job.getIf()
  or
  kind = "permission_mode" and name = "source" and
  (
    exists(job.getPermissions()) and value = "job" and evidence = job.getPermissions()
    or not exists(job.getPermissions()) and exists(job.getWorkflow().getPermissions()) and
       value = "workflow" and evidence = job.getWorkflow().getPermissions()
    or not exists(job.getPermissions()) and not exists(job.getWorkflow().getPermissions()) and
       value = "platform_default" and evidence = job
  )
select kind, job.getLocation().getFile().getRelativePath(), job.getId(), name, value,
  evidence.getLocation().getStartLine(), evidence.getLocation().getEndLine()
