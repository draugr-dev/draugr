#!/usr/bin/env bash
. "$(dirname "${BASH_SOURCE[0]}")/../fixture.sh"
repo
# sca is on and its one default scanner is off, so no scanner reads the dependencies. The MCP scan
# says so under uncovered.
CONTROLS='    sca:
      enabled: true
      trivyFs:
        enabled: false
'
descriptor
