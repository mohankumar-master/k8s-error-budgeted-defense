"""Assemble the IJIES manuscript from text_a, text_b, results_text and the figures; numbers citations by first use."""
import re, sys, os, json
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE); 
import ijies as I, text_a as A, text_b as B, results_text as RT
from refs import REF
ORDER = []
def cite(t):
    def rep(m):
        keys = [k.strip() for k in m.group(1).split(',')]; nums = []
        for k in keys:
            assert k in REF, k
            if k not in ORDER: ORDER.append(k)
            nums.append(ORDER.index(k) + 1)
        nums = sorted(set(nums)); out = []; i = 0
        while i < len(nums):
            j = i
            while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1: j += 1
            out.append(f'{nums[i]}–{nums[j]}' if j - i >= 2 else (f'{nums[i]}, {nums[j]}' if j == i + 1 else f'{nums[i]}')); i = j + 1
        return '[' + ', '.join(out) + ']'
    return re.sub(r'\[@([^\]]+)\]', rep, t)
P = lambda t: I.P(cite(t))
def main(out):
    S = json.load(open(os.path.join(HERE, '..', 'results', 'summary.json')))
    body = [I.H1('Introduction')] + [P(t) for t in A.INTRO] + [I.BUL(cite(f'({i + 1}) ' + t)) for i, t in enumerate(A.CONTRIB)]
    body += [I.H1('Related work')]
    for i, (h, t) in enumerate(A.RELATED): body += [I.H2(f'2.{i + 1} {h}'), P(t)]
    body += [P('In contrast to these studies, which address one stage and seldom verify an error rate on legitimate activity, the present work verifies an error budget at every stage and selects among five responses from measured outcomes [@ciiv,zahoor,confid,koksal,acewarp].')]
    body += [I.H1('Proposed design'), P(A.METHOD_INTRO)]
    body += [I.H2('3.1 Admission with a reference digest index'), P(A.ADM[0]),
             I.EQ(r'R(v,c)=\alpha^{U}(v)\,\left(I^{U}(v)+\varphi(c)\right),\qquad \max_{v\in F_{fix}(c)} R(v,c)\ge\theta \;\Rightarrow\; \text{refuse}', 1), P(A.ADM2),
             I.EQ(r'\exists\,k,\,f:\quad d_{img}(k,f)\ne d_{ref}(k,f)', 2), P(A.ADM3), I.FIG(1, os.path.join(HERE, 'fig', 'fig1_architecture.png'), 'Error-budgeted stages, changes of the proposed design (v2) over the previous study (v1) and the Jenkins jobs that execute the study', 10.6)]
    body += [I.H2('3.2 Detection with a tail extension and sequential confirmation'), P(A.DET[0]),
             I.EQ(r'p_d(x)=\frac{1+\left|\{i:\ s_d(x_i)\ge s_d(x)\}\right|}{n+1}', 3), P(A.DET2),
             I.EQ(r'\tilde p_d(x)=\zeta\left(1+\xi\,\frac{s_d(x)-u}{\beta}\right)^{-1/\xi},\quad s_d(x)>\max_i s_d(x_i)', 4), P(A.DET3),
             I.EQ(r'T(x)=\frac{1}{m}\sum_{d=1}^{m}\tan\left(\left(0.5-p_d(x)\right)\pi\right),\qquad p(x)=\frac{1}{2}-\frac{\arctan T(x)}{\pi}', 5), P(A.DET4),
             I.EQ(r'S_t=\max\left(0,\ S_{t-1}-\log_{10}p(x_t)-\kappa\right),\qquad \text{confirm if } S_t\ge h', 6), P(A.DET5)]
    body += [I.H2('3.3 Attribution and a response policy learned from measured outcomes'), P(A.ATTR), P(A.RESP),
             I.EQ(r'r^{*}(f)=\arg\max_{r\in E_f}\ \bar S(f,r)', 7), P(A.RESP2)]
    body += [I.H1('Testbed and Jenkins automation')]
    for i, (h, t) in enumerate(B.SETUP): body += [I.H2(f'4.{i + 1} {h}'), P(t)]
    body += [I.H1('Results and discussion')] + RT.results(I, cite, S, HERE)
    body += [I.H1('Conclusion')] + [P(t) for t in RT.conclusion(S)]
    body += [I.HX('Conflicts of Interest'), I.TB('The authors declare no conflict of interest.'),
             I.HX('Author Contributions'), I.TB('Conceptualization, Mohan Kumar T G and Sanjay H A; methodology, Mohan Kumar T G; software, Mohan Kumar T G; validation, Mohan Kumar T G and Sanjay H A; formal analysis, Mohan Kumar T G; investigation, Mohan Kumar T G; resources, Sanjay H A; data curation, Mohan Kumar T G; writing—original draft preparation, Mohan Kumar T G; writing—review and editing, Sanjay H A; visualization, Mohan Kumar T G; supervision, Sanjay H A; project administration, Sanjay H A.'),
             I.HX('Data Availability'), I.TB('The code of every experiment, the Jenkinsfiles, the raw measurements (telemetry, client logs, admission decisions, response records) and the analysis scripts are available in the public GitHub repository https://github.com/mohankumar-master/k8s-error-budgeted-defense.'),
             I.HX('References', 'ReferenceHeading')]
    body_xml = ''.join(body)
    for k in ORDER: body_xml += I.REFP(REF[k])
    unused = [k for k in REF if k not in ORDER]; print('cited', len(ORDER), 'unused', unused)
    au = (I.runs('Mohan Kumar T G', sz=22, b=True) + I.runs('1,2*', sz=22, b=True).replace('<w:b/>', '<w:b/><w:vertAlign w:val="superscript"/>') + I.runs('          ', sz=22)
          + I.runs('Sanjay H A', sz=22, b=True) + I.runs('2', sz=22, b=True).replace('<w:b/>', '<w:b/><w:vertAlign w:val="superscript"/>'))
    sup = lambda n: f'<w:r><w:rPr>{I.F}<w:i/><w:sz w:val="21"/><w:vertAlign w:val="superscript"/></w:rPr><w:t>{n}</w:t></w:r>'
    affs = [sup('1') + I.runs('Department of Information Science and Engineering, Nitte Meenakshi Institute of Technology, Nitte (Deemed to be University), Bengaluru 560064, India', sz=21, i=True),
            sup('2') + I.runs('BMS Institute of Technology and Management, Bengaluru, Visvesvaraya Technological University, Belagavi 590018, India', sz=21, i=True)]
    I.build(out, A.TITLE, au, affs, 'mohankumar.tg@nmit.ac.in', RT.abstract(S), A.KEYWORDS, [body_xml])
    return ORDER
if __name__ == '__main__': main(sys.argv[1])
