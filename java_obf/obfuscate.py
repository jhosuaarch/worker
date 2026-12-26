#!/usr/bin/env python3
import os
import re
import shutil
import sys
import zipfile


DEX_RE = re.compile(r"^classes\d*\.dex$")


def log(message):
    print(message, flush=True)


def enabled(value):
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def main():
    if len(sys.argv) not in (7, 8):
        log("usage: obfuscate.py input.apk output.apk work_dir strings flow rename [rename_package]")
        return 2
    apk_path, out_path, work_dir = sys.argv[1:4]
    do_strings = enabled(sys.argv[4])
    do_flow = enabled(sys.argv[5])
    do_rename = enabled(sys.argv[6])
    rename_package = sys.argv[7].strip() if len(sys.argv) == 8 else ""

    java = shutil.which("java")
    javac = shutil.which("javac")
    if not java or not javac:
        log("ERROR: java/javac tidak ditemukan")
        return 1

    worker_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    shellv4_dir = os.path.join(worker_root, "shellv4")
    sys.path.insert(0, shellv4_dir)
    from dex_obfuscate import DexObfuscator

    apktool_jar = os.path.join(worker_root, "secshell", "apktool.jar")
    smali_source = os.path.join(worker_root, "secshell", "SmaliTool.java")
    if not os.path.isfile(apktool_jar) or not os.path.isfile(smali_source):
        log("ERROR: apktool/SmaliTool tidak ditemukan")
        return 1

    shutil.rmtree(work_dir, ignore_errors=True)
    os.makedirs(work_dir, exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)

    obfuscator = DexObfuscator(work_dir, java, javac, apktool_jar, smali_source, log)
    with zipfile.ZipFile(apk_path, "r") as source:
        entries = source.infolist()
        dex_entries = [entry for entry in entries if DEX_RE.match(entry.filename)]
        if not dex_entries:
            log("ERROR: APK tidak memiliki classes.dex")
            return 1

        replaced = {}
        for entry in dex_entries:
            dex_in = os.path.join(work_dir, entry.filename)
            dex_out = dex_in + ".out"
            with source.open(entry, "r") as src, open(dex_in, "wb") as dst:
                shutil.copyfileobj(src, dst)
            log("Memproses %s" % entry.filename)
            obfuscator.obfuscate(
                dex_in,
                dex_out,
                entry.filename,
                strings=do_strings,
                flow=do_flow,
                callsite=False,
                rename=do_rename,
                rename_scope=rename_package,
            )
            with open(dex_out, "rb") as fh:
                replaced[entry.filename] = fh.read()

        temp_out = out_path + ".tmp"
        with zipfile.ZipFile(temp_out, "w", allowZip64=True) as target:
            for entry in entries:
                name = entry.filename
                upper = name.upper()
                if upper.startswith("META-INF/") and (
                    upper.endswith(".SF") or upper.endswith(".RSA") or
                    upper.endswith(".DSA") or upper.endswith(".EC") or
                    upper.endswith("MANIFEST.MF")
                ):
                    continue
                is_dex = name in replaced
                data = replaced[name] if is_dex else source.read(entry)
                info = zipfile.ZipInfo(name, date_time=entry.date_time)
                info.compress_type = zipfile.ZIP_DEFLATED if is_dex else entry.compress_type
                info.external_attr = entry.external_attr
                info.internal_attr = entry.internal_attr
                info.create_system = entry.create_system
                target.writestr(info, data)
    os.replace(temp_out, out_path)
    log("Output Java Obfuscator: %s (%d bytes)" % (out_path, os.path.getsize(out_path)))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        log("ERROR: %s" % exc)
        sys.exit(1)
