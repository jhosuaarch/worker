#!/usr/bin/env python3
import os
import shutil
import sys

from dex_obfuscate import DexObfuscator


def log(message):
    print(message, flush=True)


def enabled(value):
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def main():
    if len(sys.argv) not in (7, 8, 9):
        log("usage: obfuscate_dex.py input.dex output.dex work_dir strings flow rename [rename_package] [string_mode]")
        return 2
    dex_path, out_path, work_dir = sys.argv[1:4]
    do_strings = enabled(sys.argv[4])
    do_flow = enabled(sys.argv[5])
    do_rename = enabled(sys.argv[6])
    rename_package = sys.argv[7].strip() if len(sys.argv) >= 8 else ""
    string_mode = sys.argv[8].strip().lower() if len(sys.argv) >= 9 else "xor"

    with open(dex_path, "rb") as fh:
        if fh.read(4) != b"dex\n":
            log("ERROR: input bukan file DEX yang valid")
            return 1

    java = shutil.which("java")
    javac = shutil.which("javac")
    if not java or not javac:
        log("ERROR: java/javac tidak ditemukan")
        return 1

    worker_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, os.path.join(worker_root, "java_obf"))
    apktool_jar = os.path.join(worker_root, "secshell", "apktool.jar")
    smali_source = os.path.join(worker_root, "secshell", "SmaliTool.java")
    if not os.path.isfile(apktool_jar) or not os.path.isfile(smali_source):
        log("ERROR: apktool/SmaliTool tidak ditemukan")
        return 1

    shutil.rmtree(work_dir, ignore_errors=True)
    os.makedirs(work_dir, exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)

    obfuscator = DexObfuscator(work_dir, java, javac, apktool_jar, smali_source, log)
    log("Memproses input.dex")
    obfuscator.obfuscate(
        dex_path,
        out_path,
        "input.dex",
        strings=do_strings,
        flow=do_flow,
        callsite=False,
        rename=do_rename,
        rename_scope=rename_package,
        string_mode=string_mode,
    )
    if not os.path.isfile(out_path) or os.path.getsize(out_path) < 112:
        log("ERROR: output DEX tidak ditemukan")
        return 1
    log("Output Dex Obfuscator: %s (%d bytes)" % (out_path, os.path.getsize(out_path)))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        log("ERROR: %s" % exc)
        sys.exit(1)
