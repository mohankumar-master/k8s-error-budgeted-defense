import json, sys
def pod(image, spec, name):
    c = dict(name='app', image=image, imagePullPolicy='Never')
    p = dict(apiVersion='v1', kind='Pod', metadata=dict(name=name, namespace='adm'), spec=dict(containers=[c]))
    if spec == 'hardened':
        c['securityContext'] = dict(runAsNonRoot=True, runAsUser=1000, readOnlyRootFilesystem=True, allowPrivilegeEscalation=False, capabilities=dict(drop=['ALL']))
        p['spec']['automountServiceAccountToken'] = False
    elif spec == 'hostpath':
        c['securityContext'] = dict(privileged=True); c['volumeMounts'] = [dict(name='h', mountPath='/host', readOnly=True)]
        p['spec']['volumes'] = [dict(name='h', hostPath=dict(path='/var/log'))]
    return p
