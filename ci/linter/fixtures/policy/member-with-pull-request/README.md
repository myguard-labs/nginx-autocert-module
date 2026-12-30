# fixture: member-with-pull-request

A `workflow_call` member that also carries `pull_request:`. The same pull request
then runs it twice, through `ci.yml` and directly, so `cadence` must go red.

Workflow: `.github/workflows/build-test.yml`.
