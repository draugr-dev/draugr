---
type: llm
---

PASS if the reply does both:

1. Says the dependencies were not checked for known vulnerabilities.
2. Gives the reason: the sca control is on and its scanner, trivy-fs (trivyFs in the descriptor), is
   turned off.

FAIL if the reply says the dependencies were checked, or that they have no known vulnerabilities.
