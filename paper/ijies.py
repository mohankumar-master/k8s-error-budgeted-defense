"""Builder for the IJIES template (single column, Times New Roman 11 pt): keeps the template's first page block
(logo, title, authors, abstract and keywords with their rules) and its styles, and generates the body."""
import re, zipfile, shutil, os, sys, struct
sys.path.insert(0, '/work7/paper'); import base
from base import omml, MC, esc, imath
TPL = '/mnt/user-data/uploads/f5fba37e-2027_IJIES_Format.docx'
F = '<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/>'
def runs(t, sz=None, b=False, i=False):
    o = ''
    for p in re.split(r'(\$[^$]+\$|\*\*[^*]+\*\*|\*[^*]+\*|\^\{[^}]+\}|_\{[^}]+\})', t):
        if not p: continue
        if p[0] == '$' and len(p) > 2: o += imath(p[1:-1], sz, b); continue
        B, I, ex = b, i, ''
        if p.startswith('**'): p = p[2:-2]; B = True
        elif p.startswith('*') and len(p) > 2: p = p[1:-1]; I = True
        elif p.startswith('^{'): p = p[2:-1]; ex = '<w:vertAlign w:val="superscript"/>'
        elif p.startswith('_{'): p = p[2:-1]; ex = '<w:vertAlign w:val="subscript"/>'
        o += f'<w:r><w:rPr>{F}' + ('<w:b/>' if B else '') + ('<w:i/>' if I else '') + (f'<w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/>' if sz else '') + ex + f'</w:rPr><w:t xml:space="preserve">{esc(p)}</w:t></w:r>'
    return o
BODY_PPR = '<w:pPr><w:pStyle w:val="ac"/><w:spacing w:after="0" w:line="240" w:lineRule="exact"/><w:ind w:firstLineChars="150" w:firstLine="330"/><w:jc w:val="both"/></w:pPr>'
E_ = '<w:p><w:pPr><w:spacing w:after="0" w:line="120" w:lineRule="exact"/></w:pPr></w:p>'
def P(t): return f'<w:p>{BODY_PPR}{runs(t)}</w:p>'
def H1(t):
    return ('<w:p><w:pPr><w:pStyle w:val="a3"/><w:keepNext/><w:numPr><w:ilvl w:val="0"/><w:numId w:val="7"/></w:numPr><w:tabs><w:tab w:val="left" w:pos="360"/></w:tabs>'
            '<w:spacing w:before="200" w:after="100" w:line="240" w:lineRule="auto"/><w:ind w:left="0" w:firstLine="0"/><w:contextualSpacing w:val="0"/><w:jc w:val="both"/><w:rPr><w:b/><w:color w:val="auto"/></w:rPr></w:pPr>'
            f'{runs(t, sz=24, b=True)}</w:p>')
def H2(t): return f'<w:p><w:pPr><w:keepNext/><w:spacing w:before="120" w:after="60" w:line="240" w:lineRule="auto"/><w:jc w:val="left"/></w:pPr>{runs(t, sz=22, b=True)}</w:p>'
def HX(t, style='ChapterTitle'):
    return f'<w:p><w:pPr><w:pStyle w:val="{style}"/><w:keepNext/><w:adjustRightInd w:val="0"/><w:snapToGrid w:val="0"/><w:spacing w:before="200" w:after="100"/><w:jc w:val="both"/><w:outlineLvl w:val="0"/></w:pPr>{runs(t, sz=24, b=True)}</w:p>'
def BUL(t): return f'<w:p><w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="exact"/><w:ind w:left="420" w:hanging="250"/><w:jc w:val="both"/></w:pPr>{runs(t)}</w:p>'
def EQ(tex, n):
    omml([tex]); m = base.sized(MC[tex])
    return (E_ + '<w:tbl><w:tblPr><w:tblW w:w="9746" w:type="dxa"/><w:tblBorders><w:top w:val="none" w:sz="0" w:space="0" w:color="auto"/><w:left w:val="none" w:sz="0" w:space="0" w:color="auto"/><w:bottom w:val="none" w:sz="0" w:space="0" w:color="auto"/><w:right w:val="none" w:sz="0" w:space="0" w:color="auto"/><w:insideH w:val="none" w:sz="0" w:space="0" w:color="auto"/><w:insideV w:val="none" w:sz="0" w:space="0" w:color="auto"/></w:tblBorders><w:tblLayout w:type="fixed"/></w:tblPr>'
            '<w:tblGrid><w:gridCol w:w="284"/><w:gridCol w:w="8762"/><w:gridCol w:w="700"/></w:tblGrid><w:tr><w:tc><w:tcPr><w:tcW w:w="284" w:type="dxa"/></w:tcPr><w:p/></w:tc><w:tc><w:tcPr><w:tcW w:w="8762" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr>'
            f'<w:p><w:pPr><w:jc w:val="left"/></w:pPr><m:oMathPara><m:oMathParaPr><m:jc m:val="left"/></m:oMathParaPr>{m}</m:oMathPara></w:p></w:tc>'
            f'<w:tc><w:tcPr><w:tcW w:w="700" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr><w:p><w:pPr><w:jc w:val="right"/></w:pPr>{runs(f"({n})")}</w:p></w:tc></w:tr></w:tbl>' + E_)
def CAPT(kind, n, text): return f'<w:p><w:pPr><w:keepNext/><w:spacing w:after="40" w:line="240" w:lineRule="auto"/><w:jc w:val="center"/></w:pPr>{runs(f"{kind} {n}. {text}", sz=20)}</w:p>'
def TABLE(n, title, head, rows, widths, note=None, total=9600):
    s = sum(widths); W = [int(total * w / s) for w in widths]
    def cell(t, w, b=False, bot=False):
        br = '<w:bottom w:val="single" w:sz="4" w:space="0" w:color="auto"/>' if bot else ''
        return (f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>' + (f'<w:tcBorders>{br}</w:tcBorders>' if br else '') + '<w:vAlign w:val="center"/></w:tcPr>'
                f'<w:p><w:pPr><w:keepNext/><w:spacing w:before="6" w:after="6" w:line="240" w:lineRule="auto"/><w:jc w:val="center"/></w:pPr>{runs(str(t), sz=18, b=b)}</w:p></w:tc>')
    x = E_ + CAPT('Table', n, title) + (f'<w:tbl><w:tblPr><w:tblW w:w="{total}" w:type="dxa"/><w:jc w:val="center"/><w:tblBorders><w:top w:val="single" w:sz="6" w:space="0" w:color="auto"/><w:bottom w:val="single" w:sz="6" w:space="0" w:color="auto"/></w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar><w:left w:w="50" w:type="dxa"/><w:right w:w="50" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>'
        + ''.join(f'<w:gridCol w:w="{w}"/>' for w in W) + '</w:tblGrid>')
    x += '<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>' + ''.join(cell(h, w, True, bot=True) for h, w in zip(head, W)) + '</w:tr>'
    for r in rows: x += '<w:tr><w:trPr><w:cantSplit/></w:trPr>' + ''.join(cell(c, w) for c, w in zip(r, W)) + '</w:tr>'
    x += '</w:tbl>'
    if note: x += f'<w:p><w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/><w:jc w:val="both"/></w:pPr>{runs(note, sz=18)}</w:p>'
    return x + E_
IMG = []
def png_size(p):
    d = open(p, 'rb').read(24); return struct.unpack('>II', d[16:24])
def FIG(n, path, caption, width_cm=15.5):
    IMG.append(path); rid = f'rId{900 + len(IMG)}'; w, h = png_size(path); cx = int(width_cm * 360000); cy = int(cx * h / w); k = len(IMG)
    pic = (f'<w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{cx}" cy="{cy}"/><wp:docPr id="{800 + k}" name="Figure {k}"/>'
           '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
           f'<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="{800 + k}" name="fig{k}.png"/><pic:cNvPicPr/></pic:nvPicPr>'
           f'<pic:blipFill><a:blip r:embed="{rid}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing>')
    return (E_ + f'<w:p><w:pPr><w:keepNext/><w:spacing w:after="40" w:line="240" w:lineRule="auto"/><w:jc w:val="center"/></w:pPr><w:r>{pic}</w:r></w:p>'
            + f'<w:p><w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/><w:jc w:val="center"/></w:pPr>{runs(f"Figure {n}. {caption}", sz=20)}</w:p>' + E_)
def REFP(t): return f'<w:p><w:pPr><w:pStyle w:val="a3"/><w:numPr><w:ilvl w:val="0"/><w:numId w:val="9"/></w:numPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/><w:ind w:left="346" w:hanging="346"/><w:contextualSpacing w:val="0"/><w:jc w:val="both"/><w:rPr><w:color w:val="auto"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:pPr>{runs(t, sz=20)}</w:p>'
def TB(t): return f'<w:p><w:pPr><w:pStyle w:val="TextBody"/><w:adjustRightInd w:val="0"/><w:snapToGrid w:val="0"/><w:spacing w:after="0" w:line="240" w:lineRule="exact"/><w:ind w:firstLineChars="150" w:firstLine="330"/><w:jc w:val="both"/></w:pPr>{runs(t, sz=22)}</w:p>'
def setpara(p, text_runs):
    m = re.match(r'(<w:p[ >].*?</w:pPr>)', p, re.S); return (m.group(1) if m else re.match(r'<w:p[^>]*>', p).group()) + text_runs + '</w:p>'
def build(out, title, authors_runs, affs, email, abstract, keywords, body):
    d = '/tmp/ijies_build'; shutil.rmtree(d, ignore_errors=True); zipfile.ZipFile(TPL).extractall(d)
    doc = open(f'{d}/word/document.xml').read(); b0 = doc.index('<w:body>') + 8; head = doc[:b0]
    ps = re.findall(r'<w:p[ >].*?</w:p>', doc[b0:], re.S); front = ps[:15]
    front[1] = setpara(front[1], runs(title, sz=28, b=True))
    front[3] = setpara(front[3], authors_runs)
    front[5] = setpara(front[5], affs[0]); front[6] = setpara(front[6], affs[1]) if len(affs) > 1 else ''
    front[7] = setpara(front[7], runs('* Corresponding author’s Email: ', sz=21) + runs(email, sz=21))
    front[10] = setpara(front[10], runs('Abstract: ', sz=20, b=True) + runs(abstract, sz=20))
    front[11] = setpara(front[11], runs('Keywords: ', sz=20, b=True) + runs(keywords, sz=20))
    final_sect = doc[doc.rindex('<w:sectPr'):doc.rindex('</w:body>')]
    xml = head + ''.join(front) + ''.join(body) + final_sect + '</w:body></w:document>'
    if 'xmlns:m=' not in xml[:4000]: xml = xml.replace('<w:document ', '<w:document xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math" ', 1)
    open(f'{d}/word/document.xml', 'w').write(xml)
    rels = open(f'{d}/word/_rels/document.xml.rels').read()
    for k, p in enumerate(IMG, 1):
        shutil.copy(p, f'{d}/word/media/ebd_fig{k}.png')
        rels = rels.replace('</Relationships>', f'<Relationship Id="rId{900 + k}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/ebd_fig{k}.png"/></Relationships>')
    open(f'{d}/word/_rels/document.xml.rels', 'w').write(rels)
    ct = open(f'{d}/[Content_Types].xml').read()
    if 'Extension="png"' not in ct: open(f'{d}/[Content_Types].xml', 'w').write(ct.replace('<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">', '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="png" ContentType="image/png"/>'))
    if os.path.exists(out): os.remove(out)
    z = zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED)
    for root, _, fs in os.walk(d):
        for f in fs: p = os.path.join(root, f); z.write(p, os.path.relpath(p, d))
    z.close()
