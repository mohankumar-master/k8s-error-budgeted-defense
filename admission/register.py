"""Register the validating webhook for pod creation in namespace 'adm' (TLS material is created outside the repository)."""
import base64, json, subprocess, os
crt = os.environ.get('EBD_TLS_CRT', '/work9/tls/tls.crt'); ca = base64.b64encode(open(crt, 'rb').read()).decode()
subprocess.run(['k3s', 'kubectl', 'create', 'namespace', 'adm'], capture_output=True)
cfg = dict(apiVersion='admissionregistration.k8s.io/v1', kind='ValidatingWebhookConfiguration', metadata=dict(name='ebd-admission'),
           webhooks=[dict(name='admission.ebd.local', admissionReviewVersions=['v1'], sideEffects='None', failurePolicy='Fail', timeoutSeconds=30,
                          clientConfig=dict(url=os.environ.get('EBD_WEBHOOK_URL', 'https://127.0.0.1:8443/validate'), caBundle=ca),
                          namespaceSelector=dict(matchLabels={'kubernetes.io/metadata.name': 'adm'}),
                          rules=[dict(operations=['CREATE'], apiGroups=[''], apiVersions=['v1'], resources=['pods'])])])
print(subprocess.run(['k3s', 'kubectl', 'apply', '-f', '-'], input=json.dumps(cfg), text=True, capture_output=True).stdout)
