"""Store the Jenkins build metadata of a stage group next to the raw results."""
import json, os, sys, time
k = sys.argv[1]; rec = dict(job=os.environ.get('JOB_NAME'), build=os.environ.get('BUILD_NUMBER'), url=os.environ.get('BUILD_URL'), commit=os.environ.get('GIT_COMMIT'), params={x: os.environ.get(x) for x in ('REPS', 'BENIGN_MIN', 'IMPL', 'POLICY', 'SEED', 'RESPONSES', 'FAMILIES')}, finished=time.time())
open('/work9/data/jenkins_builds.jsonl', 'a').write(json.dumps(dict(stage=k, **rec)) + '\n'); print(rec)
