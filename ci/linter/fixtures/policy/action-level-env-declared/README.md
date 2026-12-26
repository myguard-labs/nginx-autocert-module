# fixture: action-level-env-declared

GitHub's action metadata has no top-level `env:` key, so a `TEST_BASE_PORT`
declared there is never set when the action runs. The linter must not count it.

`ports` must go RED here: the binding step uses `$TEST_BASE_PORT` but nothing
GitHub honours declares it. The green case, a declaration in a step's `env:`, is
`action-cross-step-declare-bind`, which also hands the value to the sibling step
through `$GITHUB_ENV`.

Action: `.github/actions/build/action.yml`.
