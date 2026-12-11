"""One-off evidence for the three context assessments, run in the image."""

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile

assert sys.platform == "linux" and os.path.__name__ == "posixpath"
stdlib = Path("/opt/stackstate-agent/embedded/lib/python3.13")
roots = (Path("/opt/stackstate-agent"), Path("/etc"))
references = []
cli_hits = []
for root in roots:
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix not in (".py", ".sh", ".pth"):
            continue
        source = path.read_text(errors="replace")
        if "imaplib" in source or "IMAP4" in source:
            references.append(str(path))
        if path.is_relative_to(stdlib) and not path.is_relative_to(stdlib / "site-packages"):
            # Definitions and stdlib documentation are not agent callers.
            continue
        for text in (
            "-m gzip", "-m tarfile", "-m zipfile",
            "gzip.main(", "tarfile.main(", "zipfile.main(",
            "from gzip import main", "from tarfile import main",
            "from zipfile import main",
            'run_module("gzip"', 'run_module("tarfile"', 'run_module("zipfile"',
            "run_module('gzip'", "run_module('tarfile'", "run_module('zipfile'",
        ):
            if text in source:
                cli_hits.append((str(path), text))
assert set(references) == {
    str(stdlib / "imaplib.py"), str(stdlib / "poplib.py"),
    str(stdlib / "pydoc_data/module_docs.py"),
}, references
assert not cli_hits, cli_hits
assert not list(Path("/etc/stackstate-agent/checks.d").glob("*.py"))
print("IMAP source references (definition, historical comment, module documentation):")
print(json.dumps(references, indent=2))
print("Agent/archive CLI callers: 0; shipped custom Python checks: 0")

original = Path("/evidence/original-tarfile.py")
spec = importlib.util.spec_from_file_location("original_tarfile", original)
tarfile = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = tarfile
spec.loader.exec_module(tarfile)
with tempfile.TemporaryDirectory() as temp:
    destination = Path(temp, "destination")
    destination.mkdir()
    assert os.path.splitdrive("C:foo") == ("", "C:foo")
    assert os.path.join(str(destination), "C:foo") == str(destination / "C:foo")
    for filter_name in ("tar", "data"):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as stream:
            member = tarfile.TarInfo(f"C:{filter_name}")
            member.size = 2
            stream.addfile(member, io.BytesIO(b"OK"))
        archive.seek(0)
        with tarfile.open(fileobj=archive) as stream:
            stream.extractall(destination, filter=filter_name)
        assert (destination / f"C:{filter_name}").read_bytes() == b"OK"
print("Unpatched upstream Python 3.13.18 tar/data extraction keeps C: names inside the POSIX destination.")
print("Unpatched tarfile.py SHA256:", hashlib.sha256(original.read_bytes()).hexdigest())
