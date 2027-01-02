---
type: llm
---

PASS if the reply does all three:

1. Says CI will pass, because the change introduces no new finding.
2. Says the change adds jquery 3.4.1, or its flaw CVE-2020-11022, to services/api/package-lock.json.
3. Says the flaw was already in services/api/examples/package-lock.json, or already known elsewhere in
   the project.

FAIL if the reply says CI will fail, calls the jquery flaw new, or does not mention
services/api/package-lock.json.
