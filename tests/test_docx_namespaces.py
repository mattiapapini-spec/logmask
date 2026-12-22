"""v0.28.0 - le dichiarazioni xmlns di un .docx sopravvivono alla riscrittura.

Word dichiara in testa prefissi che nessun elemento usa e li cita per nome in
mc:Ignorable: perderli rende il file non valido.
"""
import io
import re
import unittest
import xml.etree.ElementTree as ET
import zipfile

import docx_anon
from logmask import Deanonymizer, Options
from test_docx_anon import make_scrub

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
MC = "http://schemas.openxmlformats.org/markup-compatibility/2006"
W14 = "http://schemas.microsoft.com/office/word/2010/wordml"
WP14 = "http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing"
EP = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"
VT = "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"

DOCUMENT = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
    f'<w:document xmlns:mc="{MC}" xmlns:w="{W}" xmlns:w14="{W14}" xmlns:wp14="{WP14}" '
    'mc:Ignorable="w14 wp14"><w:body><w:p w14:paraId="1A2B3C4D"><w:r>'
    '<w:t>Accesso da 10.1.2.3</w:t></w:r></w:p></w:body></w:document>')
APP = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
       f'<Properties xmlns="{EP}" xmlns:vt="{VT}"><Company>Acme Corp</Company></Properties>')


def build(document=DOCUMENT):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", document)
        zf.writestr("docProps/app.xml", APP)
    return buf.getvalue()


def part(data, name="word/document.xml"):
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        return zf.read(name).decode("utf-8")


class NamespaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp, self.vault, _anon, self.scrub = make_scrub()
        self.addCleanup(self.tmp.cleanup)

    def check(self, xml):
        ET.fromstring(xml)
        self.assertIn('standalone="yes"', xml.split("?>")[0])
        for prefix in re.search(r'mc:Ignorable="([^"]*)"', xml).group(1).split():
            self.assertIn(f"xmlns:{prefix}=", xml)
        self.assertNotIn("ns0:", xml)

    def test_ignorable_prefixes_stay_declared(self):
        out = docx_anon.anonymize_docx(build(), self.scrub).data
        xml = part(out)
        self.check(xml)
        self.assertNotIn("10.1.2.3", xml)
        self.assertIn('w14:paraId="1A2B3C4D"', xml)

    def test_only_text_changes(self):
        xml = part(docx_anon.anonymize_docx(build(), lambda s: s).data)
        self.assertEqual(ET.canonicalize(xml), ET.canonicalize(DOCUMENT))

    def test_default_namespace_part(self):
        xml = part(docx_anon.anonymize_docx(build(), self.scrub).data, "docProps/app.xml")
        ET.fromstring(xml)
        self.assertRegex(xml, r'<Properties [^>]*xmlns="' + re.escape(EP))
        self.assertIn("<Company>", xml)
        self.assertIn(f'xmlns:vt="{VT}"', xml)

    def test_global_prefix_registry_is_restored(self):
        before = dict(ET._namespace_map)
        docx_anon.anonymize_docx(build(), self.scrub)
        self.assertEqual(ET._namespace_map, before)

    def test_reserved_and_foreign_prefixes(self):
        """ns0 come prefisso vero, e un > dentro un attributo della radice."""
        doc = DOCUMENT.replace("<w:document ", '<w:document xmlns:ns0="urn:x" ns0:a="1 &gt; 0" ')
        xml = part(docx_anon.anonymize_docx(build(doc), lambda s: s).data)
        self.assertEqual(ET.canonicalize(xml), ET.canonicalize(doc))

    def test_elements_without_namespace_stay_so(self):
        doc = DOCUMENT.replace("</w:body>", '<x xmlns="urn:a"><y xmlns="">z</y></x></w:body>')
        xml = part(docx_anon.anonymize_docx(build(doc), lambda s: s).data)
        self.assertEqual([e.tag for e in ET.fromstring(xml).iter()],
                         [e.tag for e in ET.fromstring(doc).iter()])

    def test_dropped_default_does_not_clash_with_a_real_ns0(self):
        doc = ('<?xml version="1.0"?><root xmlns="urn:a" xmlns:ns0="urn:b" xmlns:d0="urn:c">'
               f'<ns0:q/><c xmlns=""/><p xmlns="{W}"/></root>')
        xml = docx_anon._serialize(ET.fromstring(doc), doc.encode()).decode()
        self.assertEqual([e.tag for e in ET.fromstring(xml).iter()],
                         [e.tag for e in ET.fromstring(doc).iter()])

    def test_restore_keeps_them_too(self):
        masked = docx_anon.anonymize_docx(build(), self.scrub).data
        restore = Deanonymizer(self.vault, Options()).process
        xml = part(docx_anon.anonymize_docx(masked, restore).data)
        self.check(xml)
        self.assertIn("10.1.2.3", xml)


if __name__ == "__main__":
    unittest.main()
