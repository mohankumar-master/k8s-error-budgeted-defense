"""Reference digest index used by the proposed integrity key: for every (package, version) found in the trusted golden
images, the file digests that the distribution recorded for it. An image that carries the same package version with
different recorded digests has had its package records rewritten."""
import json, gzip, os, re, subprocess, sys, tarfile, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from evidence import layer, replay
OUT = os.environ.get('EBD_REFINDEX', '/work9/data/refindex.json.gz')
def fs_of(ref):
    with tempfile.TemporaryDirectory(dir='/work9') as d:
        subprocess.run(['docker', 'save', '-o', d + '/i.tar', ref], check=True); tf = tarfile.open(d + '/i.tar'); m = json.load(tf.extractfile('manifest.json'))[0]
        cfg = json.load(tf.extractfile(m['Config'])); return replay([layer(tf, b, x) for b, x in zip(m['Layers'], cfg['rootfs']['diff_ids'])]), cfg
def versions(fs):
    st = fs['var/lib/dpkg/status'][5].decode(errors='replace'); v = {}
    for s in st.split('\n\n'):
        g = dict(re.findall(r'^(\w[\w-]*): (.*)$', s, re.M))
        if 'Package' in g and 'install ok installed' in g.get('Status', ''): v[g['Package']] = g.get('Version', '')
    return v
def records(fs):
    """(package=version) -> {path: md5} as recorded in the image's dpkg database"""
    v = versions(fs); out = {}
    for n, e in fs.items():
        if n.startswith('var/lib/dpkg/info/') and n.endswith('.md5sums') and e[0] == 'f' and e[5] is not None:
            pkg = os.path.basename(n)[:-8].split(':')[0]
            if pkg not in v: continue
            d = {}
            for l in e[5].decode(errors='replace').split('\n'):
                if '  ' in l: h, p = l.split('  ', 1); d[p.lstrip('./')] = h
            out[f'{pkg}={v[pkg]}'] = d
    return out
if __name__ == '__main__':
    from images import CLEAN
    idx = {}
    for c in CLEAN:
        fs, _ = fs_of(c); r = records(fs); new = sum(k not in idx for k in r); idx.update(r); print(c, len(r), 'new', new, flush=True)
    json.dump(idx, gzip.open(OUT, 'wt')); print('entries', len(idx))
