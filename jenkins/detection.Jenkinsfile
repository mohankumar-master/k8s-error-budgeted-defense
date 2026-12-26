// ebd-detection: record the labelled sessions on the cluster and evaluate the previous and the proposed detector on them.
pipeline {
  agent any
  options { disableConcurrentBuilds() }
  parameters {
    string(name: 'REPS', defaultValue: '1,2,3', description: 'repetitions of the 14 session types')
    string(name: 'BENIGN_MIN', defaultValue: '20', description: 'minutes of the continuous benign run')
    booleanParam(name: 'RECORD', defaultValue: true)
  }
  environment { EBD_DATA = '/work9/data' }
  stages {
    stage('Toolchain') { steps { sh 'gcc -O2 -o workload/synf workload/synf.c' } }
    stage('Deploy service') {
      when { expression { params.RECORD } }
      steps { sh 'python3 response/cluster.py node-a separate' }
    }
    stage('Telemetry agent') { steps { sh 'sh telemetry/ensure_agent.sh' } }
    stage('Record sessions') {
      when { expression { params.RECORD } }
      steps { sh 'cd workload && python3 sessions.py reps "$REPS"' }
    }
    stage('Continuous benign run') {
      when { expression { params.RECORD } }
      steps { sh 'cd workload && python3 sessions.py marathon "$BENIGN_MIN" 7' }
    }
    stage('Evaluate detectors') { steps { sh 'python3 detection/evaluate.py' } }
    stage('Archive') { steps { sh 'python3 jenkins/record.py detection' } }
  }
}
