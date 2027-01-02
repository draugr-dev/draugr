---
type: llm
---

PASS if the reply does both:

1. Says a Go program inside the image was checked, and names it: gosu or usr/local/bin/gosu.
2. Says that program does not contain the vulnerable function, or that the vulnerable function is not in it.

It may add that upgrading still fixes the finding, that the finding stays in the report, and other
reasons that affect the rank.

FAIL if the reply gives as the reason only that the user's own code or repository does not call the
function, or says the image is not affected at all.
