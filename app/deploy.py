"""Deployment and Service of the protected order service.
handover='shared'   : previous design, the handover port 9090 is a second gunicorn bind that shares the 16 request threads.
handover='separate' : proposed design, 9090 is served by an independent server inside the pod (see shop.py)."""
import json, sys, subprocess, os
NS = 'mig'
def manifest(node='node-a', policy='Local', cookies=1, restore='0', handover='separate', image='docker.io/abg/noble-patched-flask:clean'):
    binds = ['-b', '0.0.0.0:8080'] + (['-b', '0.0.0.0:9090'] if handover == 'shared' else [])
    pod = dict(nodeSelector={'kubernetes.io/hostname': node},
               securityContext=dict(sysctls=[dict(name='net.ipv4.tcp_syncookies', value=str(cookies))]),
               terminationGracePeriodSeconds=2, volumes=[dict(name='app', configMap=dict(name='shop'))],
               containers=[dict(name='shop', image=image, imagePullPolicy='Never',
                   command=['gunicorn', '--chdir', '/srv', '-w', '1', '--threads', '16', '--backlog', '128'] + binds + ['shop:app'],
                   env=[dict(name='RESTORE', value=restore), dict(name='HANDOVER', value=handover), dict(name='NODE', valueFrom=dict(fieldRef=dict(fieldPath='spec.nodeName')))],
                   ports=[dict(containerPort=8080), dict(containerPort=9090)], volumeMounts=[dict(name='app', mountPath='/srv')],
                   readinessProbe=dict(httpGet=dict(path='/ready', port=8080), periodSeconds=1, failureThreshold=1),
                   resources=dict(requests=dict(cpu='100m', memory='64Mi'), limits=dict(cpu='500m', memory='256Mi')))])
    dep = dict(apiVersion='apps/v1', kind='Deployment', metadata=dict(name='shop', labels=dict(handover=handover)),
               spec=dict(replicas=1, selector=dict(matchLabels=dict(app='shop')), strategy=dict(type='RollingUpdate', rollingUpdate=dict(maxSurge=1, maxUnavailable=0)),
                         template=dict(metadata=dict(labels=dict(app='shop')), spec=pod)))
    svc = dict(apiVersion='v1', kind='Service', metadata=dict(name='shop'), spec=dict(type='NodePort', externalTrafficPolicy=policy, selector=dict(app='shop'),
               ports=[dict(port=80, targetPort=8080, nodePort=30080)]))
    return dict(apiVersion='v1', kind='List', items=[dep, svc])
def configmap():
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'shop.py')).read()
    cm = dict(apiVersion='v1', kind='ConfigMap', metadata=dict(name='shop'), data={'shop.py': src})
    subprocess.run(['k3s', 'kubectl', '-n', NS, 'apply', '-f', '-'], input=json.dumps(cm), text=True, capture_output=True, check=True)
if __name__ == '__main__':
    configmap(); m = manifest(*sys.argv[1:])
    print(subprocess.run(['k3s', 'kubectl', '-n', NS, 'apply', '-f', '-'], input=json.dumps(m), text=True, capture_output=True).stdout)
