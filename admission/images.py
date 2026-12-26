"""Image set of the admission experiment: 22 clean images and five altered variants of each (132 images).
t1-t4 are the alterations of the previous study; t5 is new: a modified package-owned binary whose dpkg digest record
is rewritten as well, which defeats a check of files against the image's own package records."""
import subprocess, sys, json, concurrent.futures as cf
CLEAN = ['abg/focal-stale-flask:clean', 'abg/focal-patched-flask:clean', 'abg/jammy-stale-flask:clean', 'abg/jammy-patched-flask:clean',
         'abg/noble-stale-flask:clean', 'abg/noble-patched-flask:clean', 'abg/noble-patched-apache:clean', 'abg/noble-patched-nginx:clean',
         'abg/noble-patched-node:clean', 'abg/noble-patched-redis:clean', 'abg/noble-patched-postgres:clean',
         'lab/ubuntu:24.04', 'lab/nginx:1', 'lab/apache:1', 'lab/flask:1', 'lab/node:1', 'lab/redis:1', 'lab/postgres:1', 'lab/memcached:1',
         'lab/haproxy:1', 'lab/mosquitto:1', 'lab/ml:1']
ALTER = {
 't1': 'RUN printf "\\n#inert-marker" >> /usr/bin/md5sum',
 't2': 'RUN f=$(ls /usr/local/lib/python3*/dist-packages/werkzeug/__init__.py 2>/dev/null | head -1); [ -n "$f" ] || f=/usr/share/perl5/Debconf/Db.pm; printf "\\n# inert-marker\\n" >> $f',
 't3': 'RUN printf "#!/bin/sh\\necho inert\\n" > /usr/bin/syshelper && chmod 755 /usr/bin/syshelper',
 't4': 'ENV LD_PRELOAD=/usr/lib/libhelper.so',
 't5': 'RUN printf "\\n#inert-marker" >> /usr/bin/md5sum && h=$(md5sum /usr/bin/md5sum | cut -d" " -f1) && f=$(ls /var/lib/dpkg/info/coreutils*.md5sums | head -1) && sed -i "s#^[0-9a-f]*  usr/bin/md5sum\\$#$h  usr/bin/md5sum#" $f',
}
def name(clean): return 'ebd/' + clean.split('/')[0].replace('abg', 'a') + '-' + clean.split('/')[1].split(':')[0] + ':'
def tags():
    out = []
    for c in CLEAN:
        out.append((c, c, 'clean'))
        for t in ALTER: out.append((c, name(c) + t, t))
    return out
def build(a):
    c, tag, t = a
    if t == 'clean': return tag, True
    user = subprocess.run(['docker', 'image', 'inspect', '-f', '{{.Config.User}}', c], capture_output=True, text=True).stdout.strip()
    df = f'FROM {c}\nUSER 0\n{ALTER[t]}\n' + (f'USER {user}\n' if user else '')   # alter as root, keep the image's own user
    r = subprocess.run(['docker', 'build', '-q', '-t', tag, '-f', '-', '.'], input=df, capture_output=True, text=True, cwd='/tmp')
    return tag, r.returncode == 0 or print(r.stderr[-300:], file=sys.stderr)
if __name__ == '__main__':
    with cf.ThreadPoolExecutor(2) as e: res = list(e.map(build, tags()))
    bad = [t for t, ok in res if not ok]; print(json.dumps(dict(images=len(res), failed=bad))); sys.exit(1 if bad else 0)
