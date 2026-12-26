"""Validating admission webhook with two keys.
Integrity key: grade beta from layer replay (modified package-owned files, unowned executables in package directories,
unowned set-user-ID files, library preload in the configuration).  MODE=v2 (proposed) adds a cross-check of the image's
own dpkg digest records against the reference index of golden images, which reveals rewritten records (alteration t5).
Risk key: the largest fixable finding R = alpha_U * (impact_U + footprint of the admitted pod spec) must stay below THETA."""
import sys, os, json, ssl, time, subprocess, tarfile, tempfile, threading, gzip
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from evidence import DB, layer, replay, analyse
from model import beta, alpha, impact, footprint2, cvss
from refindex import records
MODE = os.environ.get('EBD_MODE', 'v2'); LOGP = os.environ.get('EBD_ADM_LOG', '/work9/data/admission_decisions.jsonl')
REFIDX = json.load(gzip.open(os.environ.get('EBD_REFINDEX', '/work9/data/refindex.json.gz'))) if MODE == 'v2' else {}
db = DB(); CACHE = {}; LOG = open(LOGP, 'a', buffering=1); LK = threading.Lock(); THETA = 12
REL = {'11': '20.04', '12': '22.04', '13': '24.04'}       # major version of base-files -> Ubuntu release
def beta_prec(ev):
    e = dict(ev); e['mismatch'] = [p for p in e['mismatch'] if not p.startswith('usr/lib/python3/dist-packages/pip')]; return beta(e)
def record_check(fs):
    """proposed: compare recorded digests with the reference index; returns (rewritten paths, packages covered, packages total)"""
    rec = records(fs); bad = []; cov = 0
    for k, d in rec.items():
        ref = REFIDX.get(k)
        if ref is None: continue
        cov += 1; bad += [p for p, h in d.items() if p in ref and ref[p] != h]
    return bad, cov, len(rec)
def evaluate(image):
    ref = image.replace('docker.io/', '')
    iid = subprocess.run(['docker', 'image', 'inspect', '-f', '{{.Id}}', ref], capture_output=True, text=True).stdout.strip()
    if iid in CACHE: return CACHE[iid], 0.0, True
    t0 = time.time()
    with tempfile.TemporaryDirectory(dir='/work9') as d:
        subprocess.run(['docker', 'save', '-o', d + '/i.tar', ref], check=True); tf = tarfile.open(d + '/i.tar'); m = json.load(tf.extractfile('manifest.json'))[0]
        cfg = json.load(tf.extractfile(m['Config'])); fs = replay([layer(tf, b, x) for b, x in zip(m['Layers'], cfg['rootfs']['diff_ids'])])
    ev, pk, own = analyse(fs, cfg)
    bf = next((v for k, b, s, v in pk if b == 'base-files'), '13'); rel = REL.get(bf.split('ubuntu')[0].split('.')[0], '24.04'); f = db.match(rel, pk)
    F = []
    for (c, p), x in f.items():
        n = db.n.get(c); vec, ex = (n[3], n[6]) if n else (None, False)
        F.append(dict(cve=c, pkg=p, fix=x[2] is not None, a=alpha(vec, ex, c in db.kev), i=impact(vec), cv=cvss(vec)[2] if vec else None, kev=c in db.kev))
    b = beta_prec(ev); rw, cov, tot = ([], 0, 0)
    if MODE == 'v2':
        rw, cov, tot = record_check(fs)
        if rw: b = 3
    r = dict(beta=b, findings=F, rewritten=rw[:5], ref_cov=cov, ref_tot=tot, rel=rel); CACHE[iid] = r
    return r, time.time() - t0, False
def footprint_of(pod, c):
    sc = c.get('securityContext') or {}; ps = pod['spec'].get('securityContext') or {}
    vols = {v['name']: v for v in pod['spec'].get('volumes', [])}
    hp = any('hostPath' in vols.get(m['name'], {}) for m in c.get('volumeMounts', []))
    root = not (sc.get('runAsNonRoot') or ps.get('runAsNonRoot') or (sc.get('runAsUser') or ps.get('runAsUser') or 0) > 0)
    tok = None if pod['spec'].get('automountServiceAccountToken') is False else (pod['spec'].get('serviceAccountName') or 'default')
    cfg = dict(privileged=sc.get('privileged', False), hostPath=hp, hostPID=pod['spec'].get('hostPID', False), add=(sc.get('capabilities') or {}).get('add', []),
               token=tok, hostNetwork=pod['spec'].get('hostNetwork', False), root=root, ro=sc.get('readOnlyRootFilesystem', False), drop='ALL' in ((sc.get('capabilities') or {}).get('drop', [])))
    return footprint2(cfg)
def decide(pod):
    t0 = time.time(); reasons = []; detail = []; accept = set((pod['metadata'].get('annotations') or {}).get('risk.ebd/accept', '').split(','))
    for c in pod['spec'].get('containers', []):
        r, te, hit = evaluate(c['image']); phi = footprint_of(pod, c); worst = 0; top = None
        if r['beta'] >= 2: reasons.append(f"integrity: {c['image']} has tamper evidence (beta={r['beta']})")
        for f in r['findings']:
            if not f['fix'] or f['cve'] in accept: continue
            R = f['a'][1] * (f['i'][1] + phi[1])
            if R > worst: worst, top = R, f['cve']
        if worst >= THETA: reasons.append(f"risk: fixable {top} reaches {worst} >= {THETA} with footprint {phi[1]}")
        detail.append(dict(image=c['image'], beta=r['beta'], phi=phi[1], rmax=worst, eval_s=te, cached=hit, rewritten=r['rewritten'], ref_cov=r['ref_cov'], ref_tot=r['ref_tot'],
                           n=len(r['findings']), n_fix=sum(f['fix'] for f in r['findings']), n_kev_fix=sum(1 for f in r['findings'] if f['fix'] and f['kev'])))
    ok = not reasons
    with LK: LOG.write(json.dumps(dict(ts=time.time(), mode=MODE, pod=pod['metadata'].get('name'), allowed=ok, reasons=reasons, detail=detail, decide_s=time.time() - t0)) + '\n')
    return ok, '; '.join(reasons)
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        rv = json.loads(self.rfile.read(int(self.headers['Content-Length']))); req = rv['request']
        try: ok, msg = decide(req['object'])
        except Exception as e: ok, msg = False, f'evaluation failed: {e}'
        b = json.dumps(dict(apiVersion='admission.k8s.io/v1', kind='AdmissionReview', response=dict(uid=req['uid'], allowed=ok, status=dict(code=200 if ok else 403, message=msg or 'admitted')))).encode()
        self.send_response(200); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
class S(ThreadingMixIn, HTTPServer): daemon_threads = True
if __name__ == '__main__':
    s = S(('0.0.0.0', 8443), H); ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(os.environ.get('EBD_TLS_CRT', '/work9/tls/tls.crt'), os.environ.get('EBD_TLS_KEY', '/work9/tls/tls.key'))
    s.socket = ctx.wrap_socket(s.socket, server_side=True); print('ready', MODE, flush=True); s.serve_forever()
