#!/usr/bin/env bash
# A Go service carrying a copy of jQuery, under the descriptor `draugr init` writes for it:
# config.detect and no controls. The files turn on gosec and govulncheck for go.mod and retire.js for
# the copied library, on top of the sca, secrets and sast every scan runs. check_tools marks the three
# the files chose optional, whether or not this machine has them: without one, the scan names the
# files it would have read as not checked and passes or fails on the rest.
. "$(dirname "${BASH_SOURCE[0]}")/../fixture.sh"
printf 'module shop\n\ngo 1.22\n' >go.mod
printf 'package main\n\nfunc main() {}\n' >main.go
mkdir -p static
printf '/*! jQuery v1.8.3 jquery.com | jquery.org/license */\nvar jQuery = function () {};\n' >static/jquery-1.8.3.min.js
cat >draugr.saga.yaml <<'YAML'
project: shop
config:
  detect: true
components:
  - name: shop
    repositories:
      - url: .
YAML
git_ init -q -b main
git_ add go.mod main.go static/jquery-1.8.3.min.js draugr.saga.yaml
git_ commit -q -m "A Go service with a copied jQuery"
