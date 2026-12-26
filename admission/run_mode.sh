#!/bin/sh
# start the webhook in the given mode, submit all pod creations, stop the webhook
set -e
MODE=$1; D=$(dirname "$0")
pkill -f "admission/webhook.py" || true; sleep 1
EBD_MODE=$MODE EBD_ADM_LOG=/work9/data/admission_decisions_$MODE.jsonl python3 "$D/webhook.py" > /work9/data/webhook_$MODE.log 2>&1 &
W=$!; for i in $(seq 60); do grep -q ready /work9/data/webhook_$MODE.log && break; sleep 1; done
python3 "$D/run_admission.py" "$MODE"
kill $W
