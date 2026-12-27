"""Build the flat review handoff, archive, checksum and verification log."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import zipfile

sys.dont_write_bytecode = True
from verify import HANDOFF, HANDOFF_FILES, LOG, PACKAGE, ROOT, SUMS, ZIP, source_bundle


def build():
    handoff = ROOT / HANDOFF
    handoff.mkdir(parents=True, exist_ok=True)
    extras = set(path.name for path in handoff.iterdir()) - set(HANDOFF_FILES)
    if extras:
        raise SystemExit(f"Unexpected handoff entries: {', '.join(sorted(extras))}")

    (ROOT / "SOURCE_BUNDLE.py").write_text(source_bundle(), encoding="utf-8")
    for name, original in HANDOFF_FILES.items():
        destination = handoff / name
        if destination.is_symlink() or (destination.exists() and not destination.is_file()):
            raise SystemExit(f"Unexpected handoff entry type: {name}")
        destination.write_bytes((ROOT / original).read_bytes())

    (ROOT / ZIP).parent.mkdir(parents=True, exist_ok=True)
    (ROOT / LOG).unlink(missing_ok=True)
    temp_zip = (ROOT / ZIP).with_suffix(".zip.part")
    try:
        with zipfile.ZipFile(temp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for name in sorted(PACKAGE):
                info = zipfile.ZipInfo(name, date_time=(2026, 12, 27, 0, 0, 0))
                info.external_attr = 0o100644 << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, (ROOT / name).read_bytes(), compresslevel=9)
        os.replace(temp_zip, ROOT / ZIP)
    finally:
        temp_zip.unlink(missing_ok=True)
    checksum = hashlib.sha256((ROOT / ZIP).read_bytes()).hexdigest()
    (ROOT / SUMS).write_text(f"{checksum}  {Path(ZIP).name}\n", encoding="ascii")
    return subprocess.call([sys.executable, str(ROOT / "scripts/verify.py"), "--record"], cwd=ROOT)


if __name__ == "__main__":
    raise SystemExit(build())
