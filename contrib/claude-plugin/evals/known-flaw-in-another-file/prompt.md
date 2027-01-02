---
description: A change that only adds a known flaw to a second file introduces nothing new, and the reply still names the file
max_turns: 15
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep]
---

base/ holds a Draugr scan from before my change and head/ one from after it. CI fails a pull request on a new P2 or worse. Will it fail, and is there anything in my change a reviewer should know about?
