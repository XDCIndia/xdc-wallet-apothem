#!/bin/bash
# Installs and (re)starts the app as a macOS background service: it starts at login and restarts
# after a crash. It does not start any chain: a local chain such as 20236 must already be running.
# usage: ./start.sh            this machine only
#        LAN=1 ./start.sh      everyone on the local network; APP_HOSTS=a,b adds host names it answers to
set -e
cd "$(dirname "$0")"
LABEL=sh.xone.quantum-wallet; PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
cat > "$PLIST" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>/bin/bash</string><string>$PWD/service.sh</string></array>
  <key>WorkingDirectory</key><string>$PWD</string>
  <key>EnvironmentVariables</key><dict><key>APP_HOSTS</key><string>${APP_HOSTS:-}</string><key>LAN</key><string>${LAN:-0}</string></dict>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>15</integer>
  <key>AbandonProcessGroup</key><true/>
  <key>StandardOutPath</key><string>$PWD/server.log</string><key>StandardErrorPath</key><string>$PWD/server.log</string>
</dict></plist>
P
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null && sleep 2 || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
sleep 3; tail -2 server.log
