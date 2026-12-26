"""Submit every image of the set in three pod specifications as server-side dry runs (the webhook is called exactly as for a real deployment)."""
import json, subprocess, sys, time, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pod import pod
from images import tags
mode = sys.argv[1]; out = open(f'/work9/data/admission_{mode}.jsonl', 'w')
for i, (clean, t, alt) in enumerate(tags()):
    for spec in ('hardened', 'default', 'hostpath'):
        p = pod('docker.io/' + t, spec, f'p{i}-{spec}'); t0 = time.time()
        r = subprocess.run(['k3s', 'kubectl', 'create', '--dry-run=server', '-f', '-'], input=json.dumps(p), text=True, capture_output=True)
        out.write(json.dumps(dict(mode=mode, image=t, clean=clean, alteration=alt, spec=spec, allowed='created' in r.stdout, msg=(r.stdout + r.stderr).strip()[-300:], latency=time.time() - t0)) + '\n'); out.flush()
    print(i, t, flush=True)
