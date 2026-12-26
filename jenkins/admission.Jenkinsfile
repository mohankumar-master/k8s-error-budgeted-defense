// ebd-admission: build the 132-image set, build the reference digest index, then submit 396 pod creations as
// server-side dry runs, once through the previous webhook (MODE v1) and once through the proposed webhook (MODE v2).
pipeline {
  agent any
  options { disableConcurrentBuilds() }
  parameters { booleanParam(name: 'REBUILD_INDEX', defaultValue: false) }
  environment { EBD_DATA = '/work9/data' }
  stages {
    stage('Build image set') { steps { sh 'cd /tmp && python3 $WORKSPACE/admission/images.py' } }
    stage('Reference index') { steps { sh '[ -s /work9/data/refindex.json.gz ] && [ "$REBUILD_INDEX" = false ] || (cd admission && python3 refindex.py)' } }
    stage('Register webhook') { steps { sh 'python3 admission/register.py' } }
    stage('Admission v1 (previous)') { steps { sh 'sh admission/run_mode.sh v1' } }
    stage('Admission v2 (proposed)') { steps { sh 'sh admission/run_mode.sh v2' } }
    stage('Archive') { steps { sh 'python3 jenkins/record.py admission' } }
  }
}
