#!/bin/sh
# Start the node telemetry agent once (it must outlive the Jenkins build that starts it).
mkdir -p /work9/data
pgrep -f "telemetry/agent.py" >/dev/null || JENKINS_NODE_COOKIE=dontKillMe BUILD_ID=dontKillMe setsid nohup python3 "$(dirname "$0")/agent.py" /work9/data/tel.jsonl >/dev/null 2>&1 < /dev/null &
sleep 2; pgrep -f "telemetry/agent.py" >/dev/null && echo "agent running"
