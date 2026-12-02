/** Study observations only. An action use is not an exploitable crossing. */
import actions
import codeql.actions.security.ArtifactPoisoningQuery

from string kind, Step step, string value
where
  kind = "action" and value = step.(UsesStep).getCallee()
  or kind = "cache_option" and value = step.(UsesStep).getArgument("cache")
  or kind = "potential_untrusted_artifact_download" and
     value = step.(UntrustedArtifactDownloadStep).getPath()
select kind, step.getLocation().getFile().getRelativePath(),
  step.getEnclosingJob().getId(), step.getLocation().getStartLine(), value
