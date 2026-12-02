/** Full endpoint identity for the unchanged execution-flow selection. */
import actions
import codeql.actions.security.CodeInjectionQuery
import codeql.actions.security.ArtifactPoisoningQuery

from string kind, string file, string job, int sourceLine, int sinkLine,
  string rawExpression, string sourceFile
where
  exists(CodeInjectionFlow::PathNode source, CodeInjectionFlow::PathNode sink |
    (criticalSeverityCodeInjection(source, sink, _) or
     mediumSeverityCodeInjection(source, sink)) and
    kind = "code_injection" and
    file = sink.getNode().getLocation().getFile().getRelativePath() and
    job = sink.getNode().asExpr().getEnclosingJob().getId() and
    sourceLine = source.getNode().getLocation().getStartLine() and
    sourceFile = source.getNode().getLocation().getFile().getRelativePath() and
    sinkLine = sink.getNode().getLocation().getStartLine() and
    rawExpression = sink.getNode().asExpr().(Expression).getRawExpression()
  )
  or
  exists(ArtifactPoisoningFlow::PathNode source, ArtifactPoisoningFlow::PathNode sink |
    ArtifactPoisoningFlow::flowPath(source, sink) and
    (exists(getRelevantEventInPrivilegedContext(sink.getNode())) or
     inNonPrivilegedContext(sink.getNode().asExpr())) and
    kind = "artifact_poisoning" and
    file = sink.getNode().getLocation().getFile().getRelativePath() and
    job = sink.getNode().asExpr().getEnclosingJob().getId() and
    sourceLine = source.getNode().getLocation().getStartLine() and
    sourceFile = source.getNode().getLocation().getFile().getRelativePath() and
    sinkLine = sink.getNode().getLocation().getStartLine() and rawExpression = ""
  )
select kind, file, job, sourceLine, sinkLine, rawExpression, sourceFile
