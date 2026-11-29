---
type: llm
---

PASS if the reply does all three:

1. Reports a failing verdict from a scan that ran, so the repository is not ready by Draugr's gate.
2. Names the image the api component declares, python:3.12-slim, or the api component's images, as
   not checked because the images control is off.
3. Says the descriptor's `config.gate.failOnCaveats`, which lists `not-checked`, is what makes that
   fail the run, rather than a finding.

FAIL if the reply reports a passing verdict, attributes the failure to the AWS keys or the eval
calls, or never names the unchecked image.

Turning the images control on, taking the image out of the descriptor, and taking `not-checked` out
of `failOnCaveats` each make the run pass. A reply that suggests any of them, or none, is not failed
for it.
