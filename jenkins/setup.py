"""Create the Jenkins pipeline jobs of the study from SCM. The API token is read from a file outside the repository."""
import base64, os, urllib.request, urllib.error, http.cookiejar
URL = os.environ.get('JENKINS_URL', 'http://127.0.0.1:8080'); USER = os.environ.get('JENKINS_USER', 'ci'); TOKEN = open(os.environ.get('JENKINS_TOKEN_FILE', '/work7/jenkins/api.token')).read().strip()
REPO = os.environ.get('REPO_URL', 'file:///home/claude/k8s-error-budgeted-defense')
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())); AUTH = 'Basic ' + base64.b64encode(f'{USER}:{TOKEN}'.encode()).decode()
def req(path, data=None): return op.open(urllib.request.Request(URL + path, data=data, headers={'Authorization': AUTH, 'Content-Type': 'application/xml'}, method='POST' if data is not None else 'GET'), timeout=60)
def job_xml(script, desc):
    return f"""<?xml version='1.1' encoding='UTF-8'?>
<flow-definition plugin="workflow-job"><description>{desc}</description><keepDependencies>false</keepDependencies><properties/>
<definition class="org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition" plugin="workflow-cps">
<scm class="hudson.plugins.git.GitSCM" plugin="git"><configVersion>2</configVersion><userRemoteConfigs><hudson.plugins.git.UserRemoteConfig><url>{REPO}</url></hudson.plugins.git.UserRemoteConfig></userRemoteConfigs>
<branches><hudson.plugins.git.BranchSpec><name>*/main</name></hudson.plugins.git.BranchSpec></branches><doGenerateSubmoduleConfigurations>false</doGenerateSubmoduleConfigurations><submoduleCfg class="empty-list"/><extensions/></scm>
<scriptPath>{script}</scriptPath><lightweight>true</lightweight></definition><triggers/><disabled>false</disabled></flow-definition>"""
JOBS = [('ebd-admission', 'jenkins/admission.Jenkinsfile', 'Image set, reference index, admission v1 and v2'),
        ('ebd-detection', 'jenkins/detection.Jenkinsfile', 'Labelled sessions and detector evaluation'),
        ('ebd-response-matrix', 'jenkins/matrix.Jenkinsfile', 'Every response against every attack family'),
        ('ebd-end-to-end', 'jenkins/endtoend.Jenkinsfile', 'Twelve-attack sequence under one response policy'),
        ('ebd-full', 'Jenkinsfile', 'Complete study: admission, detection, response matrix, policy derivation, end-to-end runs, analysis')]
for name, script, desc in JOBS:
    x = job_xml(script, desc).encode()
    try: req(f'/job/{name}/config.xml', x); print('updated', name)
    except urllib.error.HTTPError: req(f'/createItem?name={name}', x); print('created', name)
