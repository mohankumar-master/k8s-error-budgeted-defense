// ebd-full: the complete study as one Jenkins pipeline. Each stage starts the job that owns that part of the experiment.
pipeline {
  agent any
  options { disableConcurrentBuilds() }
  stages {
    stage('Admission (v1 and v2)') { steps { build job: 'ebd-admission' } }
    stage('Detection sessions and evaluation') { steps { build job: 'ebd-detection', parameters: [string(name: 'REPS', value: '1,2,3'), string(name: 'BENIGN_MIN', value: '20'), booleanParam(name: 'RECORD', value: true)] } }
    stage('Response matrix, proposed') { steps { build job: 'ebd-response-matrix', parameters: [string(name: 'IMPL', value: 'v2'), string(name: 'REPS', value: '1,2')] } }
    stage('Response matrix, previous') { steps { build job: 'ebd-response-matrix', parameters: [string(name: 'IMPL', value: 'v1'), string(name: 'REPS', value: '1'), string(name: 'RESPONSES', value: 'isolate,relocate,rebuild')] } }
    stage('End-to-end runs') {
      steps {
        build job: 'ebd-end-to-end', parameters: [string(name: 'POLICY', value: 'relocate'), string(name: 'SEED', value: '21')]
        build job: 'ebd-end-to-end', parameters: [string(name: 'POLICY', value: 'v1'), string(name: 'SEED', value: '21')]
        build job: 'ebd-end-to-end', parameters: [string(name: 'POLICY', value: 'v2'), string(name: 'SEED', value: '21')]
        build job: 'ebd-end-to-end', parameters: [string(name: 'POLICY', value: 'v1'), string(name: 'SEED', value: '22')]
        build job: 'ebd-end-to-end', parameters: [string(name: 'POLICY', value: 'v2'), string(name: 'SEED', value: '22')]
      }
    }
    stage('Analysis') { steps { sh 'python3 analysis/analyse.py && python3 analysis/figures.py' } }
  }
}
