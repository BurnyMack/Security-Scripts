# DocCheck

Checks documents for active content without opening them in an application.

| Type | Looks for |
|------|-----------|
| `.docx/.xlsx/.pptx` and macro variants | VBA projects, embedded objects, ActiveX, external templates and links, DDE |
| Legacy `.doc/.xls/.ppt` (needs `olefile`) | VBA macro streams, embedded OLE objects, password protection |
| PDF | JavaScript, open and automatic actions, launch actions, embedded files, links (including inside compressed streams) |

```
pip install -e . olefile
python Tools/DocCheck/doccheck.py invoice.docm statement.pdf
```

No finding does not prove a document is safe: encrypted content cannot be
checked, and PDF filters other than Flate are not expanded. Try it:

```
python Tools/DocCheck/make_sample.py /tmp/doc && python Tools/DocCheck/doccheck.py /tmp/doc/old.doc
```
