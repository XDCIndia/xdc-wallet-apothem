#!/bin/bash
# What the background service runs. See start.sh.
cd "$(dirname "$0")" || exit 1
export PATH="$HOME/tools/node/bin:$PATH" XPQ_HOME="$HOME/net20220" XPQ_PORT_BASE=44000
# Start chain 20220 only when none of its nodes is running, so a live chain is never touched.
if ! pgrep -f "$HOME/net20220/bin/xdc-mldsa65" >/dev/null && [ -x "$HOME/src/xdc-pq-devnet/xpq" ]; then
  echo "$(date) chain 20220 is down, starting it"; (cd "$HOME/src/xdc-pq-devnet" && ./xpq start) || echo "could not start chain 20220"
fi
exec node server/server.ts "${PORT:-20221}"
