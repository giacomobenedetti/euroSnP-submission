/** Structured observations; no attacker goal is inferred by this query. */
import actions

from string kind, LocalJob job, string name, string value, AstNode evidence
where
  kind = "job" and name = "id" and value = job.getId() and evidence = job
  or
  kind = "permission" and
  exists(Permissions permissions, string raw |
    (permissions = job.getPermissions() or
     not exists(job.getPermissions()) and permissions = job.getWorkflow().getPermissions()) and
    raw = permissions.getAPermission() and
    name = raw.regexpCapture("([^:]+):\\s*(.*)", 1) and
    value = raw.regexpCapture("([^:]+):\\s*(.*)", 2) and
    evidence = permissions
  )
  or
  kind = "secret_reference" and
  exists(SecretsExpression secret |
    secret.getEnclosingJob() = job and name = secret.getFieldName() and
    name != "GITHUB_TOKEN" and value = "referenced_not_verified_available" and evidence = secret
  )
  or
  kind = "trigger" and
  exists(Event event |
    job.getATriggerEvent() = event and name = event.getName() and
    value = "declared" and evidence = event
  )
select kind, job.getLocation().getFile().getRelativePath(), job.getId(), name, value,
  evidence.getLocation().getStartLine(), evidence.getLocation().getEndLine()
