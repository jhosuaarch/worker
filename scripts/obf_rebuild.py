#!/usr/bin/env python3
import os
import re
import shutil
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SECSHELL_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "secshell"))
APKTOOL_JAR = os.path.join(SECSHELL_DIR, "apktool.jar")
SMALI_TOOL_SRC = os.path.join(SECSHELL_DIR, "SmaliTool.java")
OVERFLOW_MARKERS = ("Unsigned short value out of range", "Error while writing instruction")
JAVA_XMX = os.environ.get("OBF_JAVA_XMX", "2g")


def log(msg):
    print("[ObfRebuild] " + msg, flush=True)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = [a for a in sys.argv[1:] if a.startswith("--")]
    if len(args) != 3:
        print("usage: obf_rebuild.py <decoded_dir> <out_apk> <workdir> [--use-aapt2]", file=sys.stderr)
        sys.exit(2)
    decoded = os.path.abspath(args[0])
    out_apk = os.path.abspath(args[1])
    work = os.path.abspath(args[2])
    use_aapt2 = "--use-aapt2" in flags

    if not os.path.isfile(os.path.join(decoded, "apktool.yml")):
        log("ERROR: apktool.yml tidak ditemukan di " + decoded)
        sys.exit(1)
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)

    java = shutil.which("java")
    javac = shutil.which("javac")
    if not java or not javac:
        log("ERROR: java/javac tidak ditemukan di PATH")
        sys.exit(1)

    tool_dir = os.path.join(work, "tool")
    res = subprocess.run([javac, "-cp", APKTOOL_JAR, "-d", tool_dir, SMALI_TOOL_SRC],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        log("ERROR: gagal kompilasi SmaliTool")
        print(res.stdout)
        sys.exit(1)
    tool_cp = tool_dir + os.pathsep + APKTOOL_JAR

    def assemble(smali_dir, out_dex):
        return subprocess.run(
            [java, "-Xmx" + JAVA_XMX, "-cp", tool_cp, "SmaliTool", "assemble", smali_dir, out_dex],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )

    def list_smali_files(root):
        files = []
        for dirpath, _dirs, names in os.walk(root):
            for name in names:
                if name.endswith(".smali"):
                    files.append(os.path.join(dirpath, name))
        files.sort()
        return files

    def split_smali_dir(src_dir, dst_dir):
        files = list_smali_files(src_dir)
        if len(files) < 2:
            return False
        total = sum(os.path.getsize(f) for f in files)
        target = total / 2.0
        acc = 0
        cut = 1
        for i, f in enumerate(files):
            if i > 0 and acc >= target:
                cut = i
                break
            acc += os.path.getsize(f)
            cut = i + 1
        if cut >= len(files):
            cut = len(files) // 2
        if cut <= 0:
            cut = 1
        moved = files[cut:]
        if not moved:
            return False
        os.makedirs(dst_dir, exist_ok=True)
        for f in moved:
            rel = os.path.relpath(f, src_dir)
            dst = os.path.join(dst_dir, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.move(f, dst)
        # prune empty dirs left behind
        for dirpath, dirs, names in os.walk(src_dir, topdown=False):
            if dirpath != src_dir and not os.listdir(dirpath):
                try:
                    os.rmdir(dirpath)
                except OSError:
                    pass
        return True

    test_app = os.path.join(work, "testapp")
    os.makedirs(test_app, exist_ok=True)
    os.makedirs(os.path.join(test_app, "smali"), exist_ok=True)
    test_out = os.path.join(work, "test.dex")
    counter = [0]

    def verify_dir(smali_dir):
        smali_link = os.path.join(test_app, "smali")
        if os.path.islink(smali_link):
            os.unlink(smali_link)
        elif os.path.isdir(smali_link):
            shutil.rmtree(smali_link)
        os.symlink(smali_dir, smali_link)
        if os.path.exists(test_out):
            os.remove(test_out)
        r = assemble(test_app, test_out)
        if r.returncode != 0 and not (r.stdout or "").strip():
            # likely the JVM was killed (transient OOM); retry once
            r = assemble(test_app, test_out)
        if r.returncode == 0 and os.path.isfile(test_out):
            return True, ""
        return False, (r.stdout or "") + ("\n(exit code %d)" % r.returncode)

    def process_dir(src_dir, depth=0):
        ok, output = verify_dir(src_dir)
        if ok:
            log("OK %s" % os.path.relpath(src_dir, decoded))
            return [src_dir]
        if not any(m in output for m in OVERFLOW_MARKERS):
            log("ERROR: build smali gagal (bukan overflow) di %s" % os.path.relpath(src_dir, decoded))
            print(output[-4000:])
            raise SystemExit(1)
        if depth > 8:
            log("ERROR: split terlalu dalam di %s" % os.path.relpath(src_dir, decoded))
            raise SystemExit(1)
        counter[0] += 1
        extra = os.path.join(work, "chunks", "chunk_%02d" % counter[0])
        if not split_smali_dir(src_dir, extra):
            log("ERROR: tidak bisa memecah %s (terlalu sedikit class)" % os.path.relpath(src_dir, decoded))
            raise SystemExit(1)
        log("SPLIT %s (+%s)" % (os.path.relpath(src_dir, decoded), os.path.basename(extra)))
        return process_dir(src_dir, depth + 1) + process_dir(extra, depth + 1)

    source_dirs = []
    for name in sorted(os.listdir(decoded)):
        full = os.path.join(decoded, name)
        if os.path.isdir(full) and (name == "smali" or re.fullmatch(r"smali_classes\d+", name)):
            source_dirs.append((name, full))
    if not source_dirs:
        log("ERROR: tidak ada direktori smali di " + decoded)
        sys.exit(1)
    log("Direktori smali: %s" % ", ".join(n for n, _ in source_dirs))

    final_extra = []
    for _name, full in source_dirs:
        results = process_dir(full)
        # first result stays in original directory; any additional become extra chunks
        final_extra.extend(results[1:])

    max_num = 1
    for name in os.listdir(decoded):
        m = re.fullmatch(r"smali_classes(\d+)", name)
        if m:
            max_num = max(max_num, int(m.group(1)))
    for extra in final_extra:
        max_num += 1
        target = os.path.join(decoded, "smali_classes%d" % max_num)
        if os.path.exists(target):
            log("ERROR: target folder sudah ada: " + target)
            sys.exit(1)
        shutil.move(extra, target)
        log("Chunk baru -> %s" % os.path.basename(target))

    # Rebuild APK with apktool
    frame_dir = os.path.join(work, "framework")
    os.makedirs(frame_dir, exist_ok=True)
    cmd = [java, "-Xmx" + JAVA_XMX, "-jar", APKTOOL_JAR, "--frame-path", frame_dir,
           "b", "--force-all"]
    if use_aapt2:
        cmd.append("--use-aapt2")
    cmd += [decoded, "-o", out_apk]
    if os.path.exists(out_apk):
        os.remove(out_apk)
    log("apktool b (%d smali dir)" % (len(source_dirs) + len(final_extra)))
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if r.returncode != 0 or not os.path.isfile(out_apk):
        log("ERROR: apktool b gagal")
        out = (r.stdout or "")
        print(out[-4000:], flush=True)
        sys.exit(1)
    log("selesai: %s (%d bytes)" % (out_apk, os.path.getsize(out_apk)))


if __name__ == "__main__":
    main()
