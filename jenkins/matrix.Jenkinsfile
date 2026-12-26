// ebd-response-matrix: every response against every attack family on the cluster, then derivation of the cost-aware policy.
pipeline {
  agent any
  options { disableConcurrentBuilds() }
  parameters {
    choice(name: 'IMPL', choices: ['v2', 'v1'], description: 'v2 = proposed implementation, v1 = previous implementation')
    string(name: 'REPS', defaultValue: '1,2')
    string(name: 'FAMILIES', defaultValue: '', description: 'empty = all six')
    string(name: 'RESPONSES', defaultValue: '', description: 'empty = none,block,isolate,relocate,rebuild')
  }
  environment { EBD_DATA = '/work9/data' }
  stages {
    stage('Toolchain') { steps { sh 'gcc -O2 -o workload/synf workload/synf.c' } }
    stage('Telemetry agent') { steps { sh 'sh telemetry/ensure_agent.sh' } }
    stage('Matrix') { steps { sh 'python3 response/matrix.py "$IMPL" "$REPS" "$FAMILIES" "$RESPONSES"' } }
    stage('Derive policy') {
      when { expression { params.IMPL == 'v2' } }
      steps { sh 'python3 response/derive_policy.py' }
    }
    stage('Archive') { steps { sh 'python3 jenkins/record.py matrix' } }
  }
}
