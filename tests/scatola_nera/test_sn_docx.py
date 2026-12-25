"""Documenti .docx (Doc tecnica §6 'Card documenti', §11, §13)."""
import io
import re
import xml.etree.ElementTree as ET
import zipfile

import pytest
from sn_aiuti import SEGRETO, tn

MAIL = "mrossi@acme-corp.com"
NS = ('xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
      'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
      'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
      'xmlns:v="urn:schemas-microsoft-com:vml" '
      'xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml"')
TESTA = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
CT = "application/vnd.openxmlformats-officedocument.wordprocessingml."


def par(testo: str) -> str:
    return f'<w:p><w:r><w:t xml:space="preserve">{testo}</w:t></w:r></w:p>'


def rels(voci) -> str:
    corpo = "".join(f'<Relationship Id="rId{i}" Type="{t}" Target="{d}"{e}/>'
                    for i, (t, d, e) in enumerate(voci, 1))
    return f'{TESTA}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{corpo}</Relationships>'


def docx(corpo: str = "", parti: dict | None = None, collegamenti=()) -> bytes:
    """Un .docx minimo: corpo del documento, parti aggiuntive {nome: (xml, tipo, relazione)}."""
    parti = parti or {}
    tipi = "".join(f'<Override PartName="/{n}" ContentType="{t}"/>' for n, (_, t, _) in parti.items())
    file = {
        "[Content_Types].xml": (
            f'{TESTA}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            f'<Override PartName="/word/document.xml" ContentType="{CT}document.main+xml"/>{tipi}</Types>'),
        "_rels/.rels": rels([(REL + "officeDocument", "word/document.xml", "")]
                            + [(rel, n, "") for n, (_, _, rel) in parti.items() if n.startswith("docProps/")]),
        "word/document.xml": f"{TESTA}<w:document {NS}><w:body>{par('Verbale di prova')}{corpo}</w:body></w:document>",
    }
    voci = [(rel, "/" + n, "") for n, (_, _, rel) in parti.items() if not n.startswith("docProps/")]
    voci += [(REL + "hyperlink", d, ' TargetMode="External"') for d in collegamenti]
    file["word/_rels/document.xml.rels"] = rels(voci)
    file.update({n: TESTA + x for n, (x, _, _) in parti.items()})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, x in file.items():
            z.writestr(n, x)
    return buf.getvalue()


def parte(nome: str, radice: str, interno: str) -> dict:
    """Parte di Word (intestazione, note, commenti, ...)."""
    tipo = {"header1": "header", "footer1": "footer"}.get(nome, nome)
    return {f"word/{nome}.xml": (f"<w:{radice} {NS}>{interno}</w:{radice}>", f"{CT}{tipo}+xml", REL + tipo)}


def tutto(contenuto: bytes) -> str:
    """Tutto il testo di tutti i file dello zip: byte grezzi, testo XML riunito e attributi."""
    pezzi = []
    with zipfile.ZipFile(io.BytesIO(contenuto)) as z:
        for n in z.namelist():
            dati = z.read(n)
            pezzi += [n, dati.decode("utf-8", "replace")]
            if n.endswith((".xml", ".rels")):
                radice = ET.fromstring(dati)  # fallisce se la parte non e' ben formata
                pezzi.append("".join(radice.itertext()))
                pezzi += [v for e in radice.iter() for v in e.attrib.values()]
    return "\n".join(pezzi)


def paragrafi(contenuto: bytes) -> dict:
    """Testo dei paragrafi di ogni parte di Word."""
    w = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    with zipfile.ZipFile(io.BytesIO(contenuto)) as z:
        return {n: ["".join(t.text or "" for t in p.iter(w + "t")) for p in ET.fromstring(z.read(n)).iter(w + "p")]
                for n in z.namelist() if n.startswith("word/") and n.endswith(".xml")}


FRASE = f"Contattare {MAIL} subito"
NOTA = '<w:{tag} w:id="1">' + par(FRASE) + "</w:{tag}>"

VISIBILI = {
    "corpo": docx(par(FRASE)),
    "tabella": docx(f"<w:tbl><w:tr><w:tc>{par(FRASE)}</w:tc></w:tr></w:tbl>"),
    "intestazione": docx(parti=parte("header1", "hdr", par(FRASE))),
    "pie-di-pagina": docx(parti=parte("footer1", "ftr", par(FRASE))),
    "nota": docx(parti=parte("footnotes", "footnotes", NOTA.format(tag="footnote"))),
    "nota-finale": docx(parti=parte("endnotes", "endnotes", NOTA.format(tag="endnote"))),
    "commento": docx(parti=parte("comments", "comments", NOTA.format(tag="comment"))),
    "porzioni": docx("<w:p>" + "".join(f'<w:r><w:t xml:space="preserve">{x}</w:t></w:r>' for x in
                                      ("Contattare mro", "ssi@ac", "me-corp.c", "om subito")) + "</w:p>"),
    "casella-di-testo": docx(f"<w:p><w:r><w:pict><v:shape><v:textbox><w:txbxContent>{par(FRASE)}"
                             "</w:txbxContent></v:textbox></v:shape></w:pict></w:r></w:p>"),
    "collegamento": docx(f'<w:p><w:hyperlink r:id="rId1"><w:r><w:t>{FRASE}</w:t></w:r></w:hyperlink></w:p>',
                         collegamenti=["https://www.hooli.net/a"]),
}


def proprieta(nome: str, xml: str, tipo: str) -> dict:
    """Parte docProps/, collegata dalle relazioni del pacchetto."""
    rel = {"core": "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties",
           "app": REL + "extended-properties", "custom": REL + "custom-properties"}[nome]
    return {f"docProps/{nome}.xml": (xml, tipo, rel)}


CORE = ('<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/"><{tag}>{valore}</{tag}></cp:coreProperties>')
APP = ('<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
       "<{tag}>{valore}</{tag}></Properties>")


def core(tag: str, valore: str) -> bytes:
    return docx(parti=proprieta("core", CORE.format(tag=tag, valore=valore),
                                "application/vnd.openxmlformats-package.core-properties+xml"))


def app(tag: str, valore: str) -> bytes:
    return docx(parti=proprieta("app", APP.format(tag=tag, valore=valore),
                                "application/vnd.openxmlformats-officedocument.extended-properties+xml"))


CUSTOM = ('<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" '
          'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
          f'<property fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}" pid="2" name="Referente">'
          f"<vt:lpwstr>{MAIL}</vt:lpwstr></property></Properties>")

NASCOSTI = {
    "core-autore": core("dc:creator", MAIL),
    "core-titolo": core("dc:title", FRASE),
    "core-oggetto": core("dc:subject", FRASE),
    "core-descrizione": core("dc:description", FRASE),
    "core-parole-chiave": core("cp:keywords", MAIL),
    "core-ultima-modifica": core("cp:lastModifiedBy", MAIL),
    "app-responsabile": app("Manager", MAIL),
    "app-societa": app("Company", MAIL),
    "proprieta-personalizzate": docx(parti=proprieta(
        "custom", CUSTOM, "application/vnd.openxmlformats-officedocument.custom-properties+xml")),
    "xml-personalizzato": docx(parti={"customXml/item1.xml": (f"<dati><mail>{MAIL}</mail></dati>",
                                                              "application/xml", REL + "customXml")}),
    "testo-eliminato": docx(f'<w:p><w:del w:id="1" w:author="x"><w:r><w:delText>{FRASE}</w:delText>'
                            "</w:r></w:del></w:p>"),
    "codice-di-campo": docx('<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> HYPERLINK '
                            f'"mailto:{MAIL}" </w:instrText></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>'),
    "campo-semplice": docx(f'<w:p><w:fldSimple w:instr=" HYPERLINK mailto:{MAIL} "><w:r><w:t>x</w:t></w:r>'
                           "</w:fldSimple></w:p>"),
    "destinazione-mailto": docx('<w:p><w:hyperlink r:id="rId1"><w:r><w:t>scrivi</w:t></w:r></w:hyperlink></w:p>',
                                collegamenti=[f"mailto:{MAIL}"]),
    "testo-alternativo": docx(f'<w:p><w:r><w:drawing><wp:inline><wp:docPr id="1" name="img" descr="{FRASE}"/>'
                              "</wp:inline></w:drawing></w:r></w:p>"),
    "suggerimento-link": docx(f'<w:p><w:hyperlink w:anchor="a" w:tooltip="{MAIL}"><w:r><w:t>x</w:t></w:r>'
                              "</w:hyperlink></w:p>"),
    "glossario": docx(parti={"word/glossary/document.xml": (
        f"<w:glossaryDocument {NS}>{par(FRASE)}</w:glossaryDocument>", f"{CT}document.glossary+xml",
        REL + "glossaryDocument")}),
}


@pytest.mark.parametrize("nome", VISIBILI)
def test_docx_testo_visibile_mascherato(api, nome):
    """Doc tecnica §6: docx anonimizzato con struttura preservata; cambia solo il testo."""
    out = api.anonymize_docx(VISIBILI[nome], tenant=tn("dx" + nome))
    assert MAIL not in tutto(out)
    assert re.search(r"usr-[a-z0-9]+@[a-z0-9]+\.masked", tutto(out))
    assert "Verbale di prova" in tutto(out) and "subito" in tutto(out)
    with zipfile.ZipFile(io.BytesIO(out)) as z, zipfile.ZipFile(io.BytesIO(VISIBILI[nome])) as y:
        assert set(y.namelist()) <= set(z.namelist())


@pytest.mark.parametrize("nome", VISIBILI)
def test_docx_andata_e_ritorno(api, nome):
    """Doc tecnica §6: la card gemella ripristina un .docx mascherato."""
    t = tn("dxr" + nome)
    out = api.anonymize_docx(VISIBILI[nome], tenant=t)
    assert MAIL not in tutto(out)
    assert paragrafi(api.restore_docx(out, tenant=t)) == paragrafi(VISIBILI[nome])


@pytest.mark.parametrize("nome", NASCOSTI)
def test_docx_posti_nascosti(api, nome):
    """Doc tecnica §1 e §11: nei documenti ogni valore sensibile diventa uno pseudonimo, ovunque sia."""
    out = api.anonymize_docx(NASCOSTI[nome], tenant=tn("dxn" + nome))
    assert MAIL not in tutto(out)
    assert "Verbale di prova" in tutto(out)


AUTORI = {
    "autore-commento": docx(parti=parte("comments", "comments",
                            f'<w:comment w:id="1" w:author="Mario Rossi" w:initials="MR">{par("ok")}</w:comment>')),
    "autore-inserimento": docx('<w:p><w:ins w:id="1" w:author="Mario Rossi"><w:r><w:t>ok</w:t></w:r></w:ins></w:p>'),
    "autore-cancellazione": docx('<w:p><w:del w:id="1" w:author="Mario Rossi"><w:r><w:delText>ok</w:delText>'
                                 "</w:r></w:del></w:p>"),
    "elenco-persone": docx(parti={"word/people.xml": (
        f'<w15:people {NS}><w15:person w15:author="Mario Rossi"/></w15:people>', f"{CT}people+xml",
        "http://schemas.microsoft.com/office/2011/relationships/people")}),
    "metadato-autore": core("dc:creator", "Mario Rossi"),
    "metadato-ultima-modifica": core("cp:lastModifiedBy", "Mario Rossi"),
}


@pytest.mark.parametrize("nome", AUTORI)
def test_docx_nome_autore(api, nome):
    """Doc tecnica §1 e §8 (nomi di persona): autori di revisioni, commenti e metadati."""
    out = api.anonymize_docx(AUTORI[nome], tenant=tn("dxa" + nome))
    assert "Mario Rossi" not in tutto(out)


@pytest.mark.parametrize("testo,valore", [("src 10.20.30.40 fine", "10.20.30.40"),
                                          ("host srv-01.acme-corp.com fine", "srv-01.acme-corp.com"),
                                          ("full_name: Mario Rossi", "Mario Rossi")],
                         ids=["ip", "host", "persona"])
def test_docx_altri_tipi(api, testo, valore):
    """Doc tecnica §11: nei documenti pseudonimi, mai [ELIDED]; ripristino esatto."""
    t = tn("dxt" + valore)
    sorgente = docx(par(testo))
    out = api.anonymize_docx(sorgente, tenant=t)
    assert valore not in tutto(out) and "[ELIDED]" not in tutto(out)
    assert paragrafi(api.restore_docx(out, tenant=t)) == paragrafi(sorgente)


def test_docx_segreto(api):
    """Doc tecnica §11: nei documenti il segreto diventa secret- e non e' recuperabile."""
    t = tn("dxsec")
    out = api.anonymize_docx(docx(par(f"password={SEGRETO}")), tenant=t)
    assert SEGRETO not in tutto(out) and "secret-" in tutto(out) and "[ELIDED]" not in tutto(out)
    assert SEGRETO not in tutto(api.restore_docx(out, tenant=t))


def test_docx_stesso_token_del_testo_e_tenant_sbagliato(api):
    """Doc tecnica §2: stesso token tra docx e testo; l'altro tenant non ripristina."""
    t = tn("dxdet")
    token = api.anonymize(MAIL, tenant=t, format="text")["output"]
    out = api.anonymize_docx(VISIBILI["corpo"], tenant=t)
    assert token in tutto(out)
    assert MAIL not in tutto(api.restore_docx(out, tenant=tn("dxaltro")))


@pytest.mark.parametrize("contenuto", [b"", b"non sono uno zip", VISIBILI["corpo"][:100]],
                         ids=["vuoto", "testo", "troncato"])
def test_docx_non_valido(api, contenuto):
    """Doc tecnica §12: errore 4xx in JSON con 'detail', nessun documento."""
    r = api.post("/api/anonymize-docx", data={"tenant": "acme"}, files={"file": ("x.docx", contenuto)})
    assert 400 <= r.status_code < 500, (r.status_code, r.text)
    assert "detail" in r.json() and "document_b64" not in r.json()


def test_docx_entita_xml(api):
    """Doc tecnica §13: l'espansione di entita' XML e' bloccata."""
    bomba = ('<?xml version="1.0"?><!DOCTYPE d [<!ENTITY a "aaaaaaaaaa">'
             + "".join(f'<!ENTITY {n} "{("&" + p + ";") * 10}">' for p, n in zip("abcdefgh", "bcdefghi"))
             + f']><w:document {NS}><w:body>{par("&i;")}</w:body></w:document>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", bomba)
    r = api.post("/api/anonymize-docx", data={"tenant": "acme"}, files={"file": ("x.docx", buf.getvalue())})
    assert 400 <= r.status_code < 500, (r.status_code, r.text[:300])


def test_docx_zip_bomb(api_with):
    """Doc tecnica §5 e §13: tetto sul decompresso .docx."""
    s = api_with(env={"LOGMASK_DOCX_MAX_UNCOMPRESSED": "100000"})
    s.anonymize_docx(docx(par("piccolo")))
    r = s.post("/api/anonymize-docx", data={"tenant": "acme"},
               files={"file": ("x.docx", docx(par("a" * 500_000)))})
    assert 400 <= r.status_code < 500, (r.status_code, r.text[:300])


def test_limiti_di_dimensione(api_with):
    """Doc tecnica §13: 413 oltre il limite della richiesta."""
    s = api_with(env={"LOGMASK_MAX_BODY_BYTES": "20000"})
    assert "mrossi" not in s.anonymize("user=mrossi", format="text")["output"]
    r = s.post("/api/anonymize", json={"tenant": "acme", "text": "a " * 40_000})
    assert r.status_code == 413
