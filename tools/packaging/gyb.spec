# -*- mode: python -*-
import os
import re
import sys
from pathlib import Path
from sys import platform

from PyInstaller.utils.hooks import copy_metadata

sys.modules["FixTk"] = None

PACKAGING_DIR = Path(SPECPATH).resolve()
REPO_ROOT = PACKAGING_DIR.parents[1]

version_file = (REPO_ROOT / "src/gyb/__init__.py").read_text(encoding="utf-8")
version_match = re.search(r"^__version__ = ['\"]([^'\"]*)['\"]", version_file, re.M)
if version_match is None:
    raise RuntimeError("Could not locate __version__ in src/gyb/__init__.py")
version = version_match.group(1)

numeric_parts = [int(part) for part in re.findall(r"\d+", version)[:4]]
while len(numeric_parts) < 4:
    numeric_parts.append(0)
version_tuple = tuple(numeric_parts)
version_str = str(version_tuple)

version_info = (PACKAGING_DIR / "version_info.txt.in").read_text(encoding="utf-8")
version_info = version_info.replace("{VERSION}", version).replace(
    "{VERSION_TUPLE}", version_str
)
version_info_path = PACKAGING_DIR / "version_info.txt"
version_info_path.write_text(version_info, encoding="utf-8")
print(version_info)

# Bundle GYB's minimal Google + Let's Encrypt CA bundle and required package metadata
extra_files = [
    (str(REPO_ROOT / "src/gyb/cacerts.pem"), "."),
    *copy_metadata("google-api-python-client"),
    *copy_metadata("google-auth"),
    *copy_metadata("modern-httplib2"),
    *copy_metadata("httpcore"),
    *copy_metadata("h2"),
    *copy_metadata("click"),
]

excludes = [
    "pkg_resources",
    "FixTk",
    "tcl",
    "tk",
    "_tkinter",
    "tkinter",
    "Tkinter",
]

a = Analysis(
    [str(REPO_ROOT / "src/gyb/__main__.py")],
    pathex=[str(REPO_ROOT / "src")],
    excludes=excludes,
    datas=extra_files,
    hiddenimports=[
        "modern_httplib2.auto",
        "socks",
        "google.auth.aws",
        "google.auth.compute_engine",
        "google.auth.crypt._cryptography_rsa",
        "google.auth.external_account",
        "google.auth.external_account_authorized_user",
        "google.auth.iam",
        "google.auth.identity_pool",
        "google.auth.impersonated_credentials",
        "google.auth.pluggable",
        "google.oauth2.id_token",
        "google.oauth2.service_account",
    ],
    hooksconfig={},
    hookspath=[str(PACKAGING_DIR / "hooks")],
    runtime_hooks=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=None,
    noarchive=False,
)

filtered_datas = []
for d in a.datas:
    if "pyconfig" in d[0]:
        print(f" manually removing {d[0]}")
    elif "googleapiclient/discovery_cache/documents/" in d[0]:
        print(f" manually removing discovery JSON {d[0]}")
    else:
        print(f" LEAVING {d}")
        filtered_datas.append(d)
a.datas[:] = filtered_datas

pyz = PYZ(a.pure)

target_arch = None
codesign_identity = None
entitlements_file = None
manifest = None
version_resource = str(version_info_path)
match platform:
    case "darwin":
        codesign_identity = os.getenv("codesign_identity")
        if codesign_identity:
            entitlements_file = str(REPO_ROOT / ".github/actions/entitlements.plist")
        strip = True
    case "win32":
        target_arch = None
        strip = False
        manifest = str(PACKAGING_DIR / "gyb.exe.manifest")
    case _:
        target_arch = None
        strip = True

name = "gyb"
debug = False
bootloader_ignore_signals = False
upx = False
console = True
disable_windowed_traceback = False
argv_emulation = False

if os.getenv("PYINSTALLER_BUILD_ONEDIR"):
    # Build onedir folder
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name=name,
        debug=debug,
        bootloader_ignore_signals=bootloader_ignore_signals,
        manifest=manifest,
        strip=strip,
        upx=upx,
        console=console,
        contents_directory="lib",  # Puts DLLs/PYDs neatly under a lib/ subfolder
        disable_windowed_traceback=disable_windowed_traceback,
        argv_emulation=argv_emulation,
        target_arch=target_arch,
        codesign_identity=codesign_identity,
        entitlements_file=entitlements_file,
        version=version_resource,
    )
    coll = COLLECT(
        exe,
        a.binaries,
        a.zipfiles,
        a.datas,
        strip=strip,
        upx=upx,
        upx_exclude=[],
        name=name,
    )
else:
    # Build onefile (legacy Linux staticx)
    exe = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.zipfiles,
        a.datas,
        name=name,
        debug=debug,
        bootloader_ignore_signals=bootloader_ignore_signals,
        strip=strip,
        manifest=manifest,
        upx=upx,
        console=console,
        argv_emulation=argv_emulation,
        target_arch=target_arch,
        codesign_identity=codesign_identity,
        entitlements_file=entitlements_file,
        version=version_resource,
    )
