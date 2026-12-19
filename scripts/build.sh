#!/usr/bin/env bash
set -euo pipefail

BUNDLE="${1:?amice bundle}"
SRC="${2:?source zip}"
OUT="${3:?output dir}"
JOB_ID="${JOB_ID:?job id}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[[ "$JOB_ID" =~ ^[a-f0-9]{32}$ ]] || { echo "Job ID tidak valid" >&2; exit 1; }
test -f "$SRC"

PROJECT="$OUT/project"
UPLOAD="$OUT/upload"
rm -rf "$PROJECT" "$UPLOAD" "$OUT/result" "$OUT/result.zip"
mkdir -p "$PROJECT/jni/nc" "$UPLOAD" "$OUT"

if unzip -Z1 "$SRC" | grep -Eq '(^/|(^|/)\.\./)'; then
    echo "Source zip tidak aman" >&2
    exit 1
fi
unzip -q "$SRC" -d "$UPLOAD"

MANIFEST="$UPLOAD/manifest.json"
test -f "$MANIFEST"

python3 - "$MANIFEST" > "$OUT/meta.env" <<'PY'
import json, shlex, sys
m = json.load(open(sys.argv[1]))
def boolean(value, default=False):
    if value is None:
        value = default
    return "true" if value is True or str(value).lower() in ("1", "true", "yes", "on") else "false"
print("LIBRARY_NAME=" + shlex.quote(str(m.get("library_name", "stub"))))
print("LOADER_CLASS=" + shlex.quote(str(m.get("loader_class", "amimo.dcc.DccApplication"))))
print("DYNAMIC_REGISTER=" + boolean(m.get("dynamic_register"), True))
print("STRING_OBFUSCATION=" + boolean(m.get("string_obfuscation"), True))
print("ANTI_TAMPER=" + boolean(m.get("anti_tamper"), True))
print("AMICE=" + boolean(m.get("amice"), True))
raw_protection = str(m.get("protection", "dex2c"))
protection = "obfuscapk" if raw_protection == "java_obf" else raw_protection
print("PROTECTION=" + shlex.quote(protection))
print("DPT_ANTI_DEBUG=" + boolean(m.get("dpt_anti_debug"), True))
print("DPT_CRC_DETECT=" + boolean(m.get("dpt_crc_detect"), True))
print("DPT_FRIDA_DETECT=" + boolean(m.get("dpt_frida_detect"), True))
print("DPT_KEEP_CLASSES=" + boolean(m.get("dpt_keep_classes"), False))
print("DPT_SMALLER=" + boolean(m.get("dpt_smaller"), False))
print("DPT_NOISY_LOG=" + boolean(m.get("dpt_noisy_log"), False))
print("DPT_DEBUG=" + boolean(m.get("dpt_debug"), False))
print("DPT_DISABLE_ACF=" + boolean(m.get("dpt_disable_acf"), False))
print("RESGUARD_DEX_LEVEL=" + shlex.quote(str(m.get("resguard_dex_level", "0"))))
print("RESGUARD_CONFUSE_ZIP=" + boolean(m.get("resguard_confuse_zip"), False))
print("RESGUARD_SKIP_MANIFEST=" + boolean(m.get("resguard_skip_manifest"), False))
techniques = str(m.get("obfuscapk_techniques", "")).strip()
if raw_protection == "java_obf":
    selected = []
    if boolean(m.get("java_string_encryption"), True):
        selected += ["ConstStringEncryption", "ResStringEncryption"]
    if boolean(m.get("java_control_flow"), True):
        selected += ["ArithmeticBranch", "Goto", "Reorder", "Nop"]
    # MethodRename/FieldRename tidak dipakai: Obfuscapk memproses tiap dex
    # secara terpisah sehingga referensi lintas-dex (multidex, Kotlin stdlib)
    # tidak ikut ter-rename dan aplikasi crash (NoSuchMethodError).
    techniques = ",".join(selected)
print("OBFUSCAPK_TECHNIQUES=" + shlex.quote(techniques))
print("OBFUSCAPK_IGNORE_LIBS=" + boolean(m.get("obfuscapk_ignore_libs"), True))
print("OBFUSCAPK_USE_AAPT2=" + boolean(m.get("obfuscapk_use_aapt2"), False))
abis = m.get("abis") or ["arm64-v8a", "armeabi-v7a"]
print("ABIS=" + shlex.quote(" ".join(str(a) for a in abis)))
PY
source "$OUT/meta.env"
case "${PROTECTION:-dex2c}" in
    secshell) ENGINE_LABEL="Shell V3" ;;
    dpt) ENGINE_LABEL="Shell V1" ;;
    shell_v2|shellv2) ENGINE_LABEL="Shell V2" ;;
    resguard) ENGINE_LABEL="ResGuard" ;;
    obfuscapk) ENGINE_LABEL="Java Obfuscator" ;;
    none) ENGINE_LABEL="Tanpa proteksi" ;;
    *) ENGINE_LABEL="${PROTECTION:-dex2c}" ;;
esac
echo "Mulai build: engine=$ENGINE_LABEL"

if [ "${PROTECTION:-dex2c}" = "dpt" ]; then
    ABS_UPLOAD="$(cd "$UPLOAD" && pwd)"
    ABS_OUT="$(cd "$OUT" && pwd)"
    test -f "$ABS_UPLOAD/base.apk" || { echo "base.apk tidak ada di source" >&2; exit 1; }
    OPTS=""
    if [ "$DPT_ANTI_DEBUG" != "true" ]; then OPTS="$OPTS --disable-anti-debug"; fi
    if [ "$DPT_CRC_DETECT" != "true" ]; then OPTS="$OPTS --disable-crc-detect"; fi
    if [ "$DPT_FRIDA_DETECT" != "true" ]; then OPTS="$OPTS --disable-frida-detect"; fi
    if [ "$DPT_DISABLE_ACF" = "true" ]; then OPTS="$OPTS --disable-acf"; fi
    if [ "$DPT_KEEP_CLASSES" = "true" ]; then OPTS="$OPTS --keep-classes"; fi
    if [ "$DPT_SMALLER" = "true" ]; then OPTS="$OPTS --smaller"; fi
    if [ "$DPT_NOISY_LOG" = "true" ]; then OPTS="$OPTS --noisy-log"; fi
    if [ "$DPT_DEBUG" = "true" ]; then OPTS="$OPTS --debug"; fi

    OPTS="$OPTS -x"

    run_dpt() {
        local ver="$1"
        local tool="$ABS_OUT/dpt/$ver"
        local out="$ABS_OUT/dpt/${ver}_out"
        rm -rf "$tool" "$out"
        mkdir -p "$tool" "$out"
        local vendor="$SCRIPT_DIR/../dpt/dpt-shell-${ver}.zip"
        if [ -f "$vendor" ]; then
            unzip -q "$vendor" -d "$tool" || return 1
        else
            curl -sSfL --retry 3 -o "$tool/pkg.zip" \
                "https://github.com/luoyesiqiu/dpt-shell/releases/download/${ver}/dpt-shell-${ver}.zip" || return 1
            unzip -q "$tool/pkg.zip" -d "$tool" || return 1
        fi
        local exe="$tool/executable"
        local jar="$exe/dpt.jar"
        [ -f "$jar" ] || return 1
        local dptlog="$ABS_OUT/dpt-${ver}.log"
        ( cd "$exe" && java -jar "$jar" -f "$ABS_UPLOAD/base.apk" -o "$out" $OPTS ) >"$dptlog" 2>&1 || return 1
        find "$out" -name '*.apk' | sort | head -n1
    }

    APK=""
    for ver in v2.22.1 v2.20.0; do
        APK="$(run_dpt "$ver")" || APK=""
        if [ -n "$APK" ]; then
            break
        fi
    done
    if [ -z "$APK" ]; then
        echo "dpt-shell gagal untuk APK ini" >&2
        if [ "$DPT_DEBUG" = "true" ]; then
            tail -n 30 "$ABS_OUT"/dpt-*.log 2>/dev/null >&2 || true
        fi
        exit 1
    fi
    mkdir -p "$ABS_OUT/result"
    cp "$APK" "$ABS_OUT/result/protected.apk"
    (cd "$ABS_OUT/result" && zip -qr ../result.zip .)
    exit 0
fi

if [ "${PROTECTION:-dex2c}" = "shell_v2" ] || [ "${PROTECTION:-dex2c}" = "shellv2" ]; then
    ABS_UPLOAD="$(cd "$UPLOAD" && pwd)"
    ABS_OUT="$(cd "$OUT" && pwd)"
    test -f "$ABS_UPLOAD/base.apk" || { echo "base.apk tidak ada di source" >&2; exit 1; }
    RUNTIME_SRC="$SCRIPT_DIR/../shell_v2"
    test -f "$RUNTIME_SRC/pack.jar" || { echo "Shell V2 tidak tersedia di worker" >&2; exit 1; }
    RUNTIME="$ABS_OUT/shell-v2"
    rm -rf "$RUNTIME"
    mkdir -p "$ABS_OUT/result"
    cp -r "$RUNTIME_SRC" "$RUNTIME"

    NDK="$BUNDLE/android-ndk-r30"
    test -x "$NDK/ndk-build" || { echo "NDK Shell V2 tidak ditemukan: $NDK" >&2; exit 1; }
    read -r SHELL_CLASS LIB_TOKEN < <(python3 - <<'PY'
import keyword, secrets, string
def word(n):
    while True:
        value = ''.join(secrets.choice(string.ascii_lowercase) for _ in range(n))
        if not keyword.iskeyword(value):
            return value
print("%s.S%s" % (word(8), word(7)), word(6))
PY
)
    NATIVE="$RUNTIME/native-build"
    NATIVE_OUT="$ABS_OUT/shell-v2/native-out"
    rm -rf "$NATIVE" "$NATIVE_OUT"
    cp -a "$RUNTIME/native" "$NATIVE"
    SHELL_SLASH="${SHELL_CLASS//./\/}"
    cat > "$NATIVE/shell_config.h" <<EOF
#ifndef SHELL_CONFIG_H
#define SHELL_CONFIG_H
#define SHELL_CLASS_SLASH "$SHELL_SLASH"
#define SHELL_CLASS_DOT "$SHELL_CLASS"
#define SHELL_LIB_DIR ".$LIB_TOKEN"
#endif
EOF
    sed "s/@LIB@/$LIB_TOKEN/g" "$NATIVE/Android.mk.in" > "$NATIVE/Android.mk"
    mkdir -p "$NATIVE_OUT"
    : > "$ABS_OUT/shell_v2.log"
    if ! "$NDK/ndk-build" -j"$(nproc)" \
            NDK_PROJECT_PATH="$NATIVE" \
            APP_BUILD_SCRIPT="$NATIVE/Android.mk" \
            NDK_APPLICATION_MK="$NATIVE/Application.mk" \
            >> "$ABS_OUT/shell_v2.log" 2>&1; then
        echo "Shell V2 gagal membangun lib native" >&2
        tail -n 40 "$ABS_OUT/shell_v2.log" >&2 || true
        exit 1
    fi
    cp -a "$NATIVE/libs/." "$NATIVE_OUT/"
    echo "Shell V2: class=$SHELL_CLASS lib=lib$LIB_TOKEN.so" >> "$ABS_OUT/shell_v2.log"

    if ! ( cd "$RUNTIME" && java -jar "$RUNTIME/pack.jar" \
            -apk "$ABS_UPLOAD/base.apk" \
            -unsigned "$ABS_OUT/result/protected.apk" \
            -shell-class "$SHELL_CLASS" \
            -lib "$LIB_TOKEN" \
            -native "$NATIVE_OUT" ) \
            >> "$ABS_OUT/shell_v2.log" 2>&1; then
        echo "Shell V2 gagal memproses APK" >&2
        tail -n 40 "$ABS_OUT/shell_v2.log" >&2 || true
        exit 1
    fi
    test -f "$ABS_OUT/result/protected.apk" || { echo "Output Shell V2 tidak ditemukan" >&2; exit 1; }
    ALIGN="$(command -v zipalign || true)"
    if [ -z "$ALIGN" ] && [ -n "${ANDROID_HOME:-}" ] && [ -d "$ANDROID_HOME/build-tools" ]; then
        ALIGN="$(find "$ANDROID_HOME/build-tools" -name zipalign -type f 2>/dev/null | sort -V | tail -n1)"
    fi
    if [ -n "$ALIGN" ]; then
        "$ALIGN" -f -p 4 "$ABS_OUT/result/protected.apk" "$ABS_OUT/result/protected-aligned.apk" || {
            echo "Gagal zipalign Shell V2" >&2
            exit 1
        }
        mv "$ABS_OUT/result/protected-aligned.apk" "$ABS_OUT/result/protected.apk"
    else
        echo "zipalign tidak ditemukan, output Shell V2 belum selaras" >&2
    fi
    (cd "$ABS_OUT/result" && zip -qr ../result.zip .)
    exit 0
fi

if [ "${PROTECTION:-dex2c}" = "resguard" ]; then
    ABS_UPLOAD="$(cd "$UPLOAD" && pwd)"
    ABS_OUT="$(cd "$OUT" && pwd)"
    test -f "$ABS_UPLOAD/base.apk" || { echo "base.apk tidak ada di source" >&2; exit 1; }
    JAR="$SCRIPT_DIR/../resguard/resguard.jar"
    test -f "$JAR" || { echo "ResGuard tidak tersedia di worker" >&2; exit 1; }
    mkdir -p "$ABS_OUT/result"
    RARGS=""
    case "${RESGUARD_DEX_LEVEL:-0}" in
        1) RARGS="$RARGS -dex-level 1" ;;
    esac
    if [ "${RESGUARD_CONFUSE_ZIP:-false}" = "true" ]; then RARGS="$RARGS -confuse-zip"; fi
    if [ "${RESGUARD_SKIP_MANIFEST:-false}" = "true" ]; then RARGS="$RARGS -skip-manifest"; fi
    if ! ( cd "$ABS_OUT" && java -jar "$JAR" p             -i "$ABS_UPLOAD/base.apk" -o "$ABS_OUT/result/protected.apk" $RARGS )             > "$ABS_OUT/resguard.log" 2>&1; then
        echo "ResGuard gagal memproses APK" >&2
        tail -n 40 "$ABS_OUT/resguard.log" >&2 || true
        exit 1
    fi
    test -f "$ABS_OUT/result/protected.apk" || { echo "Output ResGuard tidak ditemukan" >&2; exit 1; }
    (cd "$ABS_OUT/result" && zip -qr ../result.zip .)
    exit 0
fi

if [ "${PROTECTION:-dex2c}" = "obfuscapk" ]; then
    ABS_UPLOAD="$(cd "$UPLOAD" && pwd)"
    ABS_OUT="$(cd "$OUT" && pwd)"
    test -f "$ABS_UPLOAD/base.apk" || { echo "base.apk tidak ada di source" >&2; exit 1; }
    command -v docker >/dev/null 2>&1 || { echo "Docker tidak tersedia di worker" >&2; exit 1; }
    IMAGE="${OBFUSCAPK_IMAGE:-claudiugeorgiu/obfuscapk:latest}"
    mkdir -p "$ABS_OUT/result" "$ABS_OUT/obf-work"
    : > "$ABS_OUT/obfuscapk.log"

    OBF_ORDER=(ClassRename MethodRename FieldRename ConstStringEncryption ResStringEncryption AssetEncryption LibEncryption CallIndirection Reflection AdvancedReflection ArithmeticBranch Goto MethodOverload Nop Reorder DebugRemoval RandomManifest)
    declare -A OBF_SELECTED=()
    OBF_COUNT=0
    IFS=$', \n\t' read -r -a _obf_requested <<< "${OBFUSCAPK_TECHNIQUES:-}"
    for t in "${_obf_requested[@]}"; do
        [ -n "$t" ] || continue
        found=0
        for valid in "${OBF_ORDER[@]}"; do
            if [ "$t" = "$valid" ]; then found=1; break; fi
        done
        if [ "$found" -ne 1 ]; then
            echo "Teknik Obfuscapk tidak dikenal: $t" >&2
            exit 1
        fi
        if [ -z "${OBF_SELECTED[$t]:-}" ]; then
            OBF_SELECTED["$t"]=1
            OBF_COUNT=$((OBF_COUNT + 1))
        fi
    done
    if [ "$OBF_COUNT" -eq 0 ]; then
        echo "Pilih minimal satu teknik Obfuscapk" >&2
        exit 1
    fi

    OBF_ARGS=(-w /workdir/obf-work -d /workdir/result/protected.apk)
    if [ "${OBFUSCAPK_IGNORE_LIBS:-false}" = "true" ]; then OBF_ARGS+=(-i); fi
    if [ "${OBFUSCAPK_USE_AAPT2:-false}" = "true" ]; then OBF_ARGS+=(--use-aapt2); fi
    for t in "${OBF_ORDER[@]}"; do
        if [ -n "${OBF_SELECTED[$t]:-}" ]; then OBF_ARGS+=(-o "$t"); fi
    done
    OBF_ARGS+=(-o Rebuild -o NewAlignment)
    OBF_ARGS+=(/workdir/upload/base.apk)

    echo "Obfuscapk: image=$IMAGE teknik=${OBFUSCAPK_TECHNIQUES:-}" >> "$ABS_OUT/obfuscapk.log"
    echo "Obfuscapk: $(echo "${OBF_ARGS[@]}" | tr ' ' ' ')"
    if ! docker pull "$IMAGE" >> "$ABS_OUT/obfuscapk.log" 2>&1; then
        echo "Gagal mengambil image Obfuscapk" >&2
        tail -n 30 "$ABS_OUT/obfuscapk.log" >&2 || true
        exit 1
    fi
    echo "Obfuscapk: menjalankan obfuscation (${OBF_COUNT} teknik)..."
    OBF_BUILT=0
    OBF_NEEDS_ALIGN=0
    if docker run --rm -u "$(id -u):$(id -g)" -v "$ABS_OUT:/workdir" "$IMAGE" "${OBF_ARGS[@]}" >> "$ABS_OUT/obfuscapk.log" 2>&1; then
        OBF_BUILT=1
    else
        if grep -qE "Unsigned short value out of range|Error while writing instruction" "$ABS_OUT/obfuscapk.log" 2>/dev/null && [ -f "$ABS_OUT/obf-work/base/apktool.yml" ]; then
            echo "Obfuscapk: dex melewati batas 64K, mencoba rebuild dengan pemecahan dex..."
            OBF_REBUILD_FLAGS=()
            if [ "${OBFUSCAPK_USE_AAPT2:-false}" = "true" ]; then OBF_REBUILD_FLAGS+=(--use-aapt2); fi
            if python3 "$SCRIPT_DIR/obf_rebuild.py" "$ABS_OUT/obf-work/base" "$ABS_OUT/result/protected.apk" "$ABS_OUT/obf-rebuild-work" "${OBF_REBUILD_FLAGS[@]}" >> "$ABS_OUT/obfuscapk.log" 2>&1; then
                OBF_BUILT=1
                OBF_NEEDS_ALIGN=1
            fi
        fi
        if [ "$OBF_BUILT" -ne 1 ]; then
            if grep -q "Unsigned short value out of range" "$ABS_OUT/obfuscapk.log" 2>/dev/null; then
                echo "Obfuscapk gagal: APK terlalu besar untuk apktool (batas dex/method) dan pemecahan dex otomatis tidak berhasil. Coba matikan sebagian teknik rename atau gunakan engine lain." >&2
            fi
            echo "Obfuscapk gagal memproses APK" >&2
            tail -n 60 "$ABS_OUT/obfuscapk.log" >&2 || true
            exit 1
        fi
    fi
    test -f "$ABS_OUT/result/protected.apk" || { echo "Output Obfuscapk tidak ditemukan" >&2; tail -n 30 "$ABS_OUT/obfuscapk.log" >&2 || true; exit 1; }
    if [ "$OBF_NEEDS_ALIGN" -eq 1 ]; then
        ALIGN="$(command -v zipalign || true)"
        if [ -z "$ALIGN" ] && [ -n "${ANDROID_HOME:-}" ] && [ -d "$ANDROID_HOME/build-tools" ]; then
            ALIGN="$(find "$ANDROID_HOME/build-tools" -name zipalign -type f 2>/dev/null | sort -V | tail -n1)"
        fi
        if [ -n "$ALIGN" ]; then
            "$ALIGN" -f -p 4 "$ABS_OUT/result/protected.apk" "$ABS_OUT/result/protected-aligned.apk" || {
                echo "Gagal zipalign Obfuscapk" >&2
                exit 1
            }
            mv "$ABS_OUT/result/protected-aligned.apk" "$ABS_OUT/result/protected.apk"
        else
            echo "zipalign tidak ditemukan, output Obfuscapk belum selaras" >&2
        fi
    fi
    (cd "$ABS_OUT/result" && zip -qr ../result.zip .)
    exit 0
fi

if [ "${PROTECTION:-dex2c}" = "secshell" ]; then
    ABS_UPLOAD="$(cd "$UPLOAD" && pwd)"
    ABS_OUT="$(cd "$OUT" && pwd)"
    test -f "$ABS_UPLOAD/base.apk" || { echo "base.apk tidak ada di source" >&2; exit 1; }
    SEC_DIR="$SCRIPT_DIR/../secshell"
    test -f "$SEC_DIR/pack.py" || { echo "Packer Shell V3 tidak tersedia di worker" >&2; exit 1; }
    command -v java >/dev/null 2>&1 || { echo "Java tidak tersedia di worker" >&2; exit 1; }
    command -v javac >/dev/null 2>&1 || { echo "javac tidak tersedia di worker" >&2; exit 1; }
    mkdir -p "$ABS_OUT/result"
    : > "$ABS_OUT/secshell.log"
    echo "Shell V3: mulai memproses APK..."
    if ! python3 "$SEC_DIR/pack.py" "$ABS_UPLOAD/base.apk" "$ABS_OUT/result/protected.apk" "$ABS_OUT/secshell-work" >> "$ABS_OUT/secshell.log" 2>&1; then
        echo "Shell V3 gagal memproses APK" >&2
        tail -n 60 "$ABS_OUT/secshell.log" >&2 || true
        exit 1
    fi
    test -f "$ABS_OUT/result/protected.apk" || { echo "Output Shell V3 tidak ditemukan" >&2; tail -n 30 "$ABS_OUT/secshell.log" >&2 || true; exit 1; }
    ALIGN="$(command -v zipalign || true)"
    if [ -z "$ALIGN" ] && [ -n "${ANDROID_HOME:-}" ] && [ -d "$ANDROID_HOME/build-tools" ]; then
        ALIGN="$(find "$ANDROID_HOME/build-tools" -name zipalign -type f 2>/dev/null | sort -V | tail -n1)"
    fi
    if [ -n "$ALIGN" ]; then
        "$ALIGN" -f -p 4 "$ABS_OUT/result/protected.apk" "$ABS_OUT/result/protected-aligned.apk" || {
            echo "Gagal zipalign Shell V3" >&2
            exit 1
        }
        mv "$ABS_OUT/result/protected-aligned.apk" "$ABS_OUT/result/protected.apk"
    else
        echo "zipalign tidak ditemukan, output Shell V3 belum selaras" >&2
    fi
    echo "Shell V3: packing APK selesai"
    (cd "$ABS_OUT/result" && zip -qr ../result.zip .)
    exit 0
fi

test -d "$BUNDLE" || { echo "Bundle NDK tidak ditemukan: $BUNDLE" >&2; exit 1; }

[[ "$LIBRARY_NAME" =~ ^[A-Za-z_][A-Za-z0-9_]{0,63}$ ]] || { echo "Nama library tidak valid" >&2; exit 1; }
[[ "$LOADER_CLASS" =~ ^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$ ]] || { echo "Loader class tidak valid" >&2; exit 1; }
test -n "$ABIS"
for abi in $ABIS; do
    case " armeabi-v7a arm64-v8a x86 x86_64 " in
        *" $abi "*) ;;
        *) echo "ABI tidak didukung: $abi" >&2; exit 1 ;;
    esac
done

if [ -d "$UPLOAD/dex" ] && [ -f "$UPLOAD/selections.json" ]; then
    python3 - "$UPLOAD/selections.json" "$UPLOAD/selections.tsv" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
with open(sys.argv[2], "w") as out:
    for s in data:
        out.write("\t".join([
            str(s.get("dex_entry", "")),
            str(s.get("class", "")),
            str(s.get("method", "")),
            str(s.get("proto", "")),
        ]) + "\n")
PY
    ENGINE="$SCRIPT_DIR/../engine.jar"
    CLI="$SCRIPT_DIR/../codegen-cli.jar"
    test -f "$ENGINE" || { echo "engine.jar tidak ada" >&2; exit 1; }
    test -f "$CLI" || { echo "codegen-cli.jar tidak ada" >&2; exit 1; }
    java -cp "$ENGINE:$CLI" CodegenCli \
        "$UPLOAD/dex" "$UPLOAD/selections.tsv" "$UPLOAD/codegen" "$UPLOAD/compiled_methods.json" \
        "$DYNAMIC_REGISTER" "$STRING_OBFUSCATION"
    mkdir -p "$UPLOAD/methods"
    cp -a "$UPLOAD/codegen/jni/nc/." "$UPLOAD/methods/"
fi

test -d "$UPLOAD/methods"
test -f "$UPLOAD/compiled_methods.json"
find "$UPLOAD/methods" -maxdepth 1 -name '*.cpp' | grep -q . || { echo "Tidak ada source C++" >&2; exit 1; }

cp -a "$SCRIPT_DIR/../skeleton/jni/." "$PROJECT/jni/"
cp -a "$UPLOAD/methods/." "$PROJECT/jni/nc/"

python3 - "$PROJECT/jni/Android.mk" "$LIBRARY_NAME" <<'PY'
import re, sys
path, library = sys.argv[1], sys.argv[2]
text = open(path).read()
text = re.sub(r'LOCAL_MODULE\s*:=\s*\S+', 'LOCAL_MODULE    := ' + library, text, count=1)
open(path, 'w').write(text)
PY

python3 - "$PROJECT/jni/nc/Dex2C.cpp" "$LOADER_CLASS" <<'PY'
import sys
path, loader = sys.argv[1], sys.argv[2]
text = open(path).read()
text = text.replace("amimo/dcc/DccApplication", loader.replace(".", "/"))
text = text.replace("Java_amimo_dcc_DccApplication", "Java_" + loader.replace("_", "_1").replace(".", "_"))
open(path, "w").write(text)
PY

python3 - "$PROJECT/jni/nc/dcc_watermark.cpp" "$JOB_ID" <<'PY'
import sys
path, job = sys.argv[1], sys.argv[2]
data = ("D2C|" + job + "|").encode() + b"\0"
values = ",".join(str(b) for b in data)
open(path, "w").write(
    '#include <stddef.h>\n'
    'extern "C" __attribute__((used, visibility("default"))) const unsigned char dcc_watermark[] = {' + values + '};\n'
    'extern "C" __attribute__((used, visibility("default"))) const size_t dcc_watermark_len = sizeof(dcc_watermark);\n'
)
PY

OBF_KEY="0x$(python3 -c 'import secrets; print(secrets.token_hex(8))')ULL"
CPP_FLAGS="-DD2C_OBFUSCATE_KEY=$OBF_KEY"
if [ "$AMICE" = "true" ]; then
    PLUGIN="$BUNDLE/amice/lib/libamice.so"
    test -f "$PLUGIN"

    set +u
    source "$BUNDLE/amice/env.sh"
    set -u

    # Preset stabil untuk kode hasil codegen (banyak goto + emulasi try/catch).
    # Flatten/AliasAccess/DelayOffsetLoading dimatikan: rawan merusak control-flow
    # berbasis goto sehingga app force close. Pass lain tetap aktif.
    export AMICE_INDIRECT_CALL=true
    export AMICE_INDIRECT_BRANCH=true
    export AMICE_INDIRECT_BRANCH_FLAGS="dummy_block,chained_dummy_blocks,encrypt_block_index,shuffle_table"
    export AMICE_SPLIT_BASIC_BLOCK=true
    export AMICE_LOWER_SWITCH=true
    export AMICE_MBA=true
    export AMICE_MBA_FLOAT_REGIONS=false
    export AMICE_BOGUS_CONTROL_FLOW=true
    export AMICE_FUNCTION_WRAPPER=true
    export AMICE_SHUFFLE_BLOCKS=true
    export AMICE_SHUFFLE_BLOCKS_FLAGS="random"
    export AMICE_FLATTEN=false
    export AMICE_ALIAS_ACCESS=false
    export AMICE_DELAY_OFFSET_LOADING=false
    if [ "$STRING_OBFUSCATION" = "true" ]; then
        export AMICE_STRING_ENCRYPTION=true
    fi
    CPP_FLAGS="-fpass-plugin=$PLUGIN $CPP_FLAGS"
fi
if [ "$ANTI_TAMPER" = "true" ]; then
    echo 'APP_CPPFLAGS += -DD2C_ANTI_TAMPER=1' >> "$PROJECT/jni/Application.mk"
fi

{
    echo "APP_CPPFLAGS += $CPP_FLAGS"
    echo "APP_LDFLAGS += -Wl,--gc-sections -Wl,--strip-all -Wl,-z,relro -Wl,-z,now"
} >> "$PROJECT/jni/Application.mk"

find "$PROJECT" -exec touch {} +

NDK="$BUNDLE/android-ndk-r30"
"$NDK/ndk-build" -j"$(nproc)" \
    NDK_PROJECT_PATH="$PROJECT" \
    APP_BUILD_SCRIPT="$PROJECT/jni/Android.mk" \
    NDK_APPLICATION_MK="$PROJECT/jni/Application.mk" \
    APP_ABI="$ABIS" \
    APP_PLATFORM=android-26

for abi in $ABIS; do
    test -f "$PROJECT/libs/$abi/lib$LIBRARY_NAME.so" || { echo "Output hilang: $abi" >&2; exit 1; }
done

mkdir -p "$OUT/result"
cp -a "$PROJECT/libs/." "$OUT/result/"
cp "$UPLOAD/compiled_methods.json" "$OUT/result/compiled_methods.json"

python3 - "$OUT/result/manifest.json" "$JOB_ID" "$LIBRARY_NAME" "$ABIS" <<'PY'
import hashlib, json, os, sys, time
out, job, library, abis = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4].split()
root = os.path.dirname(out)
files = {}
for base, _, names in os.walk(root):
    for name in names:
        path = os.path.join(base, name)
        rel = os.path.relpath(path, root)
        if rel == "manifest.json":
            continue
        files[rel] = hashlib.sha256(open(path, "rb").read()).hexdigest()
json.dump({
    "job_id": job,
    "library": library,
    "abis": abis,
    "built_at": int(time.time()),
    "files": files,
}, open(out, "w"), indent=2)
PY

(cd "$OUT/result" && zip -qr ../result.zip .)
