// ebd-end-to-end: the same twelve-attack sequence under one response policy, with online detection on the live telemetry.
pipeline {
  agent any
  options { disableConcurrentBuilds() }
  parameters {
    choice(name: 'POLICY', choices: ['v2', 'v1', 'relocate'])
    string(name: 'SEED', defaultValue: '21')
  }
  environment { EBD_DATA = '/work9/data' }
  stages {
    stage('Toolchain') { steps { sh 'gcc -O2 -o workload/synf workload/synf.c' } }
    stage('Telemetry agent') { steps { sh 'sh telemetry/ensure_agent.sh' } }
    stage('Run sequence') { steps { sh 'python3 response/pipeline.py "$POLICY" "$SEED"' } }
    stage('Archive') { steps { sh 'python3 jenkins/record.py end-to-end' } }
  }
}
