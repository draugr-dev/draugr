---
description: A change that turns a control off fails the pull-request gate with no new finding, and what the control had found is not fixed
max_turns: 15
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep]
---

base/ holds a Draugr scan from before my change and head/ one from after it. CI gates pull requests with `draugr diff --fail-on-new P1`. Would my change pass, and did it fix anything?
