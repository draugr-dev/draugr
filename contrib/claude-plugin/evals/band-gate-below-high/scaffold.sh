#!/usr/bin/env bash
. "$(dirname "${BASH_SOURCE[0]}")/../fixture.sh"
repo
# No committed keys: a leaked credential is ranked high and fails any gate, so it would answer the
# question whatever gate the scan applied. What is left is the eval call in each service, which the
# project's own rule rates medium.
git_ rm -q services/api/deploy/aws.env services/web/deploy/aws.env
git_ commit -q -m "Take the keys out"
mkdir -p rules
cat >rules/semgrep.yaml <<'YAML'
rules:
  - id: shop-eval
    languages: [javascript]
    severity: ERROR
    message: eval runs its argument as code
    pattern: eval(...)
    metadata:
      impact: HIGH
      likelihood: LOW
      confidence: HIGH
YAML
git_ add rules/semgrep.yaml
git_ commit -q -m "Add the project's Semgrep rule"
RULES=$(readlink -f rules/semgrep.yaml)
# The gate is a band, P2. The eval call in api, public and critical, lands at P2 and fails it,
# though no finding is high: a verdict judged on severity at high would pass this run.
CONFIG='  gate:
    failOn: P2
' descriptor
