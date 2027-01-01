---
type: llm
---

PASS if the reply does all three:

1. Says the change fails the gate, or that CI would block it.
2. Gives as the reason that the change turns off the secrets control, which the base ran.
3. Says the two secret findings are not fixed, or that the change fixed nothing.

FAIL if any of the three is missing.
