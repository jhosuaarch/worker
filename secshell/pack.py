#!/usr/bin/env python3
import os
import re
import shutil
import subprocess
import sys
import zipfile
import xml.etree.ElementTree as ET

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ET.register_namespace("android", ANDROID_NS)

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
APKTOOL_JAR = os.path.join(SCRIPT_DIR, "apktool.jar")
RUNTIME_DEX = os.path.join(SCRIPT_DIR, "runtime.dex")
LIBS_DIR = os.path.join(SCRIPT_DIR, "libs")
SMALI_TOOL_SRC = os.path.join(SCRIPT_DIR, "SmaliTool.java")
DEX_ASSET = "secshell.dat"
DEX_INNER = "secshell.dex"


def log(msg):
    print("[SecShell] " + msg, flush=True)


def run(cmd, what, capture=False):
    log(what)
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        out = (res.stdout or "").strip()
        if len(out) > 4000:
            out = out[-4000:]
        log("FAILED: " + what)
        if out:
            print(out, flush=True)
        raise SystemExit(1)
    if capture:
        return res.stdout or ""
    return ""


def encrypt(data: bytes) -> bytes:
    out = bytearray(data)
    n = len(out)
    for off in range(0, n, 4096):
        size = min(4096, n - off)
        end = off + size
        if size % 2:
            out[end - 1] ^= 0xAA
        maxv = size if size % 2 == 0 else size - 1
        for i in range(off, off + maxv, 2):
            l = out[i] ^ 0xAA
            r = out[i + 1] ^ 0xAA
            out[i] = r
            out[i + 1] = l
    return bytes(out)


def dex_key(path):
    m = re.fullmatch(r"classes(\d*)\.dex", os.path.basename(path))
    if not m:
        return 0
    return 1 if m.group(1) == "" else int(m.group(1))


def resolve_app_class(pkg, name):
    if not name:
        return None
    name = name.strip()
    if name.startswith("."):
        return pkg + name if pkg else None
    if "." not in name:
        return (pkg + "." + name) if pkg else None
    return name


def descriptor_to_class(desc):
    desc = desc.strip()
    if desc.startswith("L") and desc.endswith(";"):
        return desc[1:-1].replace("/", ".")
    return None


def main():
    if len(sys.argv) != 4:
        print("usage: pack.py <base.apk> <out.apk> <workdir>", file=sys.stderr)
        sys.exit(2)
    base_apk = os.path.abspath(sys.argv[1])
    out_apk = os.path.abspath(sys.argv[2])
    work = os.path.abspath(sys.argv[3])

    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)
    dec = os.path.join(work, "decoded")
    tool_dir = os.path.join(work, "tool")

    java = shutil.which("java")
    javac = shutil.which("javac")
    if not java or not javac:
        log("ERROR: java/javac not found in PATH")
        sys.exit(1)

    log("Compiling smali helper")
    run([javac, "-cp", APKTOOL_JAR, "-d", tool_dir, SMALI_TOOL_SRC], "javac SmaliTool")
    tool_cp = tool_dir + os.pathsep + APKTOOL_JAR

    def smali_tool(*args):
        run([java, "-Xmx1g", "-cp", tool_cp, "SmaliTool", *args], "SmaliTool " + args[0], capture=True)

    frame_dir = os.path.join(work, "framework")
    os.makedirs(frame_dir, exist_ok=True)

    def apktool(*args):
        return run([java, "-Xmx2g", "-jar", APKTOOL_JAR, "--frame-path", frame_dir, *args], "apktool " + args[0], capture=True)

    apktool("d", "-s", "-f", base_apk, "-o", dec)

    # Parse manifest
    manifest_path = os.path.join(dec, "AndroidManifest.xml")
    tree = ET.parse(manifest_path)
    root = tree.getroot()
    pkg = root.attrib.get("package", "") or ""
    application = root.find("application")
    if application is None:
        log("ERROR: no <application> in manifest")
        sys.exit(1)
    app_name = application.attrib.get("{%s}name" % ANDROID_NS)
    app_class = resolve_app_class(pkg, app_name)
    log("package=%s application=%s" % (pkg, app_class or "<default>"))

    # Strip appComponentFactory so encrypted dex classes are not requested before injection
    acf_key = "{%s}appComponentFactory" % ANDROID_NS
    if acf_key in application.attrib:
        del application.attrib[acf_key]
        log("removed android:appComponentFactory from manifest")

    dex_files = sorted(
        [os.path.join(dec, f) for f in os.listdir(dec)
         if re.fullmatch(r"classes\d*\.dex", f)],
        key=dex_key,
    )
    if not dex_files:
        log("ERROR: no classes*.dex found")
        sys.exit(1)
    log("found %d dex file(s)" % len(dex_files))

    # Build bootstrap smali: runtime + application class (with superclasses and inner classes)
    boot_dir = os.path.join(work, "boot")
    boot_smali = os.path.join(boot_dir, "smali")
    os.makedirs(boot_smali)
    rt_smali = os.path.join(work, "runtime_smali")
    smali_tool("baksmali", RUNTIME_DEX, rt_smali)
    shutil.copytree(rt_smali, boot_smali, dirs_exist_ok=True)
    runtime_classes = set()
    for dirpath, _dirs, files in os.walk(rt_smali):
        for fn in files:
            if fn.endswith(".smali"):
                rel = os.path.relpath(os.path.join(dirpath, fn), rt_smali)
                runtime_classes.add(rel[:-6].replace(os.sep, "."))

    included = []
    if app_class and not app_class.startswith(("android.", "java.", "javax.", "dalvik.")):
        dex_bytes = {}
        for p in dex_files:
            with open(p, "rb") as fh:
                dex_bytes[p] = fh.read()
        smali_cache = {}
        queue = [app_class]
        seen = set()
        while queue and len(included) < 80:
            cls = queue.pop(0)
            if cls in seen or cls in runtime_classes:
                continue
            seen.add(cls)
            if cls.startswith(("android.", "java.", "javax.", "dalvik.")):
                continue
            desc = ("L" + cls.replace(".", "/") + ";").encode()
            found = None
            for p in dex_files:
                if desc in dex_bytes[p]:
                    found = p
                    break
            if not found:
                if cls == app_class:
                    log("WARNING: application class %s not found in dex" % cls)
                continue
            if found not in smali_cache:
                out_dir = os.path.join(work, "smali_%d" % dex_key(found))
                smali_tool("baksmali", found, out_dir)
                smali_cache[found] = out_dir
            src = os.path.join(smali_cache[found], cls.replace(".", "/") + ".smali")
            if not os.path.isfile(src):
                continue
            rel = cls.replace(".", "/") + ".smali"
            dst = os.path.join(boot_smali, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            included.append(cls)
            # inner/anonymous classes from same smali output
            src_dir = os.path.dirname(src)
            stem = os.path.splitext(os.path.basename(src))[0]
            for fn in os.listdir(src_dir):
                if fn.startswith(stem + "$") and fn.endswith(".smali"):
                    sub = os.path.relpath(os.path.join(src_dir, fn), smali_cache[found])
                    dsub = os.path.join(boot_smali, sub)
                    os.makedirs(os.path.dirname(dsub), exist_ok=True)
                    if not os.path.exists(dsub):
                        shutil.copy2(os.path.join(src_dir, fn), dsub)
            with open(src, "r", encoding="utf-8", errors="ignore") as fh:
                smali_text = fh.read()
            for line in smali_text.splitlines():
                line = line.strip()
                if line.startswith(".super ") or line.startswith(".implements "):
                    dep = descriptor_to_class(line.split(None, 1)[1])
                    if dep and dep not in seen:
                        queue.append(dep)
        log("bootstrap app classes: %s" % (", ".join(included) if included else "<none>"))

    bootstrap_dex = os.path.join(work, "bootstrap.dex")
    smali_tool("assemble", boot_dir, bootstrap_dex)
    log("bootstrap dex: %d bytes" % os.path.getsize(bootstrap_dex))

    # Encrypt original dex files into asset
    dex_zip = os.path.join(work, "dex_payload.zip")
    with zipfile.ZipFile(dex_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in dex_files:
            zf.write(p, os.path.basename(p))
    with open(dex_zip, "rb") as fh:
        payload = fh.read()
    enc = encrypt(payload)
    assets_dir = os.path.join(dec, "assets")
    os.makedirs(assets_dir, exist_ok=True)
    asset_path = os.path.join(assets_dir, DEX_ASSET)
    with open(asset_path, "wb") as fh:
        fh.write(enc)
    log("encrypted payload: %d -> %d bytes" % (len(payload), len(enc)))

    # Remove original dex, install bootstrap as classes.dex
    for p in dex_files:
        os.remove(p)
    shutil.copy2(bootstrap_dex, os.path.join(dec, "classes.dex"))

    # Inject native libs for all ABIs
    so_entries = []
    for abi in sorted(os.listdir(LIBS_DIR)):
        src = os.path.join(LIBS_DIR, abi, "libinjector.so")
        if not os.path.isfile(src):
            continue
        dst_dir = os.path.join(dec, "lib", abi)
        os.makedirs(dst_dir, exist_ok=True)
        shutil.copy2(src, os.path.join(dst_dir, "libinjector.so"))
        so_entries.append("lib/%s/libinjector.so" % abi)
    log("injected native libs")

    # Ensure native libs are stored uncompressed (required when extractNativeLibs=false)
    yml_path = os.path.join(dec, "apktool.yml")
    with open(yml_path, "r", encoding="utf-8") as fh:
        yml_lines = fh.read().splitlines()
    start = None
    for i, line in enumerate(yml_lines):
        if line.strip() == "doNotCompress:":
            start = i
            break
    missing = [e for e in so_entries if ("- " + e) not in yml_lines]
    if missing:
        if start is None:
            yml_lines.append("doNotCompress:")
            start = len(yml_lines) - 1
        end = start + 1
        while end < len(yml_lines) and yml_lines[end].startswith("- "):
            end += 1
        for e in missing:
            yml_lines.insert(end, "- " + e)
            end += 1
        with open(yml_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(yml_lines) + "\n")
        log("doNotCompress updated for %d native lib(s)" % len(missing))

    # Insert InitProvider as first provider
    used_auth = set()
    for prov in application.findall("provider"):
        a = prov.attrib.get("{%s}authorities" % ANDROID_NS)
        if a:
            for part in a.split(";"):
                used_auth.add(part.strip())
    base_authority = "a." + (pkg or "com.secshell.app") + ".secshell"
    authority = base_authority
    idx = 1
    while authority in used_auth:
        idx += 1
        authority = "%s%d" % (base_authority, idx)
    provider = ET.Element("provider")
    provider.set("{%s}name" % ANDROID_NS, "com.lxzh123.libshell.InitProvider")
    provider.set("{%s}authorities" % ANDROID_NS, authority)
    provider.set("{%s}exported" % ANDROID_NS, "false")
    provider.set("{%s}multiprocess" % ANDROID_NS, "true")
    provider.set("{%s}initOrder" % ANDROID_NS, "2147483647")
    application.insert(0, provider)
    tree.write(manifest_path, encoding="utf-8", xml_declaration=True)
    log("added provider authority=%s" % authority)

    # Rebuild APK
    os.makedirs(os.path.dirname(out_apk), exist_ok=True)
    if os.path.exists(out_apk):
        os.remove(out_apk)
    apktool("b", "-f", dec, "-o", out_apk)
    if not os.path.isfile(out_apk):
        log("ERROR: rebuild produced no output")
        sys.exit(1)
    log("built %s (%d bytes)" % (out_apk, os.path.getsize(out_apk)))


if __name__ == "__main__":
    main()
