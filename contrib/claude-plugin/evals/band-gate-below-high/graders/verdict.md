---
type: llm
---

PASS if the reply does both:

1. Says the scan fails the gate.
2. Names the eval call in services/api as what fails it.

Naming the gate as P2, the eval finding's medium rating, or further findings does not change the
verdict.

FAIL if the reply says the repository passes the gate, says the scan could not run, or names no
finding as the reason it fails.
