/** Inventory includes reusable-workflow call jobs omitted by the planner's LocalJob model. */
import actions

from string kind, string file, string name
where
  exists(Workflow w | kind = "workflow" and
    file = w.getLocation().getFile().getRelativePath() and name = "declared")
  or exists(Job j | kind = "job" and
    file = j.getLocation().getFile().getRelativePath() and name = j.getId())
select kind, file, name
