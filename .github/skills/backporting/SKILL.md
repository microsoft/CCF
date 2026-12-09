---
name: backporting
user-invocable: false
description: "Backport merged PRs from main to a release/N.x LTS branch. Covers labels, easy-to-review cherry-pick and fixup commit structure, and the Backport checks workflow."
---

# Backporting

Use this skill to prepare or update a PR that targets a `release/N.x` branch.
The [release process](../../../doc/contribute/release_ccf.rst) defines the policy.
The "Backport checks" workflow (`.github/workflows/backport-checks.yml`) runs `scripts/backport.py` on every PR into `release/**`.
It verifies that every commit with a `(cherry picked from commit ...)` line exactly matches the unmodified result of `git cherry-pick` of a commit merged to `main` since the release branched, including unresolved conflicts when present.
The checker accepts Git's `merge`, `diff3`, and `zdiff3` conflict styles and disables `rerere` during replay so recorded resolutions cannot be blended into the expected result.
Reviewers can focus on the separate conflict-resolution and release-specific fixup commits rather than re-reviewing the cherry-picks.
Fixups remain subject to normal review; passing the checker does not establish that conflicts have been correctly resolved or that the final branch builds and passes tests.

## Structure for reviewability

- Backport only PRs that have merged to `main`.
  Cherry-pick the commit that the PR's squash merge created on `main`, never the PR's own head commits.
- Keep the PR easy to review by separating unchanged cherry-picks from release-specific changes:
  1. Put `git -c rerere.enabled=false cherry-pick -x <commit on main>` commits first, unchanged and in `main` merge order, one per backported PR.
     Disable `rerere` for these picks so cached conflict resolutions are not applied automatically.
  2. Put anything needed to adapt, build, or test the change on `release/N.x` in small, separate fixup commits without a `(cherry picked from commit ...)` line.
  Place a fixup before or between cherry-picks only when needed (for example, a prep fixup or conflict-resolution fixup so a later commit cherry-picks cleanly).
- Never edit a cherry-pick commit or fold release-specific fixes into it.
  CI replays each cherry-pick onto its parent commit and requires an identical tree, including any unresolved conflicts.
- If a commit does not cherry-pick cleanly, keep an explicit cherry-pick commit containing the unmodified cherry-pick result, including conflict markers where present.
  For text conflicts, stage the files with their conflict markers intact and run `git cherry-pick --continue`, retaining the `(cherry picked from commit ...)` line.
  For conflicts without markers (such as modify/delete or binary conflicts), stage the files exactly as Git left them.
  If this produces an empty cherry-pick, retain it with `git commit --allow-empty --no-edit` rather than skipping it.
  Resolve the conflicts and make any release-specific adaptations in small, separate fixup commits without a cherry-pick line.
  Do not abort and replace the cherry-pick with a blended manual port, or squash the fixups into it.
  Name the original commit and PR in each fixup message, and identify the conflict-resolution and adaptation commits in the PR description so reviewers can review those diffs in isolation.
  Conflict markers must not remain in the final branch tree.
- Prefer rebasing onto `release/N.x` when updating the branch locally so the commit list stays easy to review.
- Label the original PR `N.x-todo` and the backport PR `N.x-backport`.
  CI does not check labels; the releaser scans for `N.x-todo`.
- Title the PR as the release process describes, and link each original PR in the description.
- Verify locally with `scripts/backport.py --base origin/release/N.x` before pushing.
