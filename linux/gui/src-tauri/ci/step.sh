#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs a command and turns the lines that tell why it failed into annotations on GitHub.
set -uo pipefail
out=$(mktemp)
bash -eo pipefail -c "$1" 2>&1 | tee "$out" && exit 0
grep -aE "error|ERROR|Error:|FAIL|panicked" "$out" | grep -avE "^::|could not compile" | awk '!seen[$0]++' | head -9 | sed "s/^/::error::/"
tail -8 "$out" | grep -av "^::" | sed "s/^/::warning::/"
exit 1
