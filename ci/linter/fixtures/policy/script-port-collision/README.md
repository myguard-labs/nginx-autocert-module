# fixture: script-port-collision

A script under `ci/tools/` and a workflow job claim the same port. The jobs call
such scripts, so `ports` must read them too.

Workflow: `.github/workflows/ci.yml`. Script: `ci/tools/check.sh`.
