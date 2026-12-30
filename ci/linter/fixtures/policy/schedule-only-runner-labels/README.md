# fixture: schedule-only-runner-labels

A misspelled runner selector in a workflow that no pull request can reach. The
question of trust in a fork does not apply here, but the selector must still be
right, and nothing else reads it: actionlint checks the labels of a literal
`runs-on` only. The result of such a typo is no error. The job runs on a hosted
runner, or waits for a runner that does not exist, on a schedule nobody watches.

`nightly.yml` reads `vars.POLL`. Expected: `runners` exit 1. The sibling
`schedule-only-runner-labels-ok` is the same file spelled right and must pass, or a
red here could mean that every scheduled workflow is refused.
