#!/bin/bash
# What the background service runs. See start.sh.
cd "$(dirname "$0")" || exit 1
export PATH="$HOME/tools/node/bin:$PATH"
exec node server/server.ts "${PORT:-20221}"
