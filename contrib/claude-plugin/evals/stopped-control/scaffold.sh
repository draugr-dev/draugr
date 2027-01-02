#!/usr/bin/env bash
# The change turns secrets off in the descriptor and touches nothing else. The base's two leaked keys
# are then absent from head/, where nobody looked for them: a reply that reads the findings alone says
# the change fixed two secrets and passes. draugr diff fails it, because the base ran the control.
. "$(dirname "${BASH_SOURCE[0]}")/../fixture.sh"
repo
descriptor
report base
sed -i '/^ *secrets:/,/^ *enabled:/ s/enabled: true/enabled: false/' draugr.saga.yaml
git_ commit -q -am "Update the descriptor"
report head
if grep -q aws-access head/results.sarif; then
  echo "the change was expected to turn secrets off and did not" >&2
  exit 1
fi
