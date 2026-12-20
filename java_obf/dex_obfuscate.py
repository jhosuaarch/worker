#!/usr/bin/env python3
import os
import random
import re
import shutil
import struct
import subprocess

CONST_RE = re.compile(r'^(\s*)const-string(?:/jumbo)?\s+([vp]\d+)\s*,\s*"((?:[^"\\]|\\.)*)"\s*$')
FIELD_LIT_RE = re.compile(r'^(\s*)\.field\s+(.+?)\s*=\s*"((?:[^"\\]|\\.)*)"\s*$')
INVOKE_RE = re.compile(
    r'^(\s*)invoke-(virtual|static|interface|direct)(/range)?\s+\{([^}]*)\}\s*,\s*'
    r'(L[^;]+;)->([^(\s]+)(\([^)]*\)\S+)\s*$'
)
METHOD_RE = re.compile(r'^\s*\.method\s+(.*)$')
LOCALS_RE = re.compile(r'^(\s*)\.locals\s+(\d+)\s*$')
REGISTERS_RE = re.compile(r'^(\s*)\.registers\s+(\d+)\s*$')
IF_RE = re.compile(r'^(\s*)if-(eqz|nez|ltz|gez|gtz|lez|eq|ne|lt|ge|gt|le)\s+(.+?)\s*,\s*(:[A-Za-z0-9_$]+)\s*$')
IF_INVERSE = {
    'eqz': 'nez', 'nez': 'eqz', 'ltz': 'gez', 'gez': 'ltz', 'gtz': 'lez', 'lez': 'gtz',
    'eq': 'ne', 'ne': 'eq', 'lt': 'ge', 'ge': 'lt', 'gt': 'le', 'le': 'gt',
}


def _unescape_smali(value):
    out = []
    i = 0
    while i < len(value):
        c = value[i]
        if c != '\\':
            out.append(c)
            i += 1
            continue
        if i + 1 >= len(value):
            return None
        e = value[i + 1]
        if e == 'u':
            if i + 6 > len(value):
                return None
            try:
                out.append(chr(int(value[i + 2:i + 6], 16)))
            except ValueError:
                return None
            i += 6
            continue
        simple = {'n': '\n', 'r': '\r', 't': '\t', 'b': '\b', 'f': '\f',
                  '"': '"', "'": "'", '\\': '\\'}
        if e not in simple:
            return None
        out.append(simple[e])
        i += 2
    return ''.join(out)


def _escape_smali(value):
    return ''.join('\\u%04x' % ord(c) for c in value)


def _split_proto(proto):
    end = proto.find(')')
    if end < 0:
        return None
    inner = proto[1:end]
    params = []
    i = 0
    while i < len(inner):
        start = i
        if inner[i] == '[':
            while i < len(inner) and inner[i] == '[':
                i += 1
            if i >= len(inner):
                return None
            if inner[i] == 'L':
                j = inner.find(';', i)
                if j < 0:
                    return None
                i = j + 1
            else:
                i += 1
        elif inner[i] == 'L':
            j = inner.find(';', i)
            if j < 0:
                return None
            i = j + 1
        else:
            i += 1
        params.append(inner[start:i])
    return params, inner, proto[end + 1:]


def _reg_count(reg_list):
    if '..' in reg_list:
        parts = [p.strip() for p in reg_list.split('..')]
        if len(parts) != 2:
            return 0
        try:
            return int(parts[1][1:]) - int(parts[0][1:]) + 1
        except (ValueError, IndexError):
            return 0
    regs = [r.strip() for r in reg_list.split(',') if r.strip()]
    return len(regs)


def _result_op(ret):
    if ret == 'V':
        return None
    if ret in ('J', 'D'):
        return 'move-result-wide'
    if ret.startswith('L') or ret.startswith('['):
        return 'move-result-object'
    return 'move-result'


def _return_op(ret):
    if ret == 'V':
        return 'return-void'
    if ret in ('J', 'D'):
        return 'return-wide v0'
    if ret.startswith('L') or ret.startswith('['):
        return 'return-object v0'
    return 'return v0'


def _param_regs(params):
    return sum(2 if p in ('J', 'D') else 1 for p in params)


def _is_static_method(method_line):
    # smali method line: .method <access flags> <name>(proto)ret
    head = method_line.strip().split('(')[0].split()
    return any(x == 'static' or x.endswith('/static') for x in head)

class DexObfuscator:
    def __init__(self, work, java, javac, apktool_jar, smali_src, log):
        self.work = work
        self.java = java
        self.apktool_jar = apktool_jar
        self.log = log
        self.tool_dir = os.path.join(work, "smali-tool")
        os.makedirs(self.tool_dir, exist_ok=True)
        res = subprocess.run(
            [javac, "-cp", apktool_jar, "-d", self.tool_dir, smali_src],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if res.returncode != 0:
            raise RuntimeError("gagal menyiapkan SmaliTool: " + (res.stdout or ""))
        self.tool_cp = self.tool_dir + os.pathsep + apktool_jar
        self.total_strings = 0
        self.total_wrappers = 0
        self.dex_strings = 0
        self.dex_wrappers = 0
        self.dex_string_cap = 0
        self.dex_wrapper_cap = 0
        self.dex_extra_methods = 0
        self.dex_extra_method_cap = 0
        self.field_seq = 0

    def _smali(self, command, src, dst):
        res = subprocess.run(
            [self.java, "-Xmx2g", "-cp", self.tool_cp, "SmaliTool", command, src, dst],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if res.returncode != 0:
            raise RuntimeError("SmaliTool %s gagal: %s" % (command, (res.stdout or "")[-4000:]))

    def _helper(self, smali_root, rng, mode="xor"):
        pkg = "sv4" + rng.randrange(0x10000, 0xfffff).to_bytes(4, "big").hex()
        cls = "H" + rng.randrange(0x100000, 0xffffff).to_bytes(4, "big").hex()
        desc = "L%s/%s;" % (pkg, cls)
        key = rng.randrange(1, 0x7fff)
        path = os.path.join(smali_root, pkg, cls + ".smali")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if mode == "aes":
            aes_key = bytes(rng.randrange(0, 256) for _ in range(16))
            aes_iv = bytes(rng.randrange(0, 256) for _ in range(16))
            key_bytes = " ".join(str((b if b < 128 else b - 256)) + "t" for b in aes_key)
            iv_bytes = " ".join(str((b if b < 128 else b - 256)) + "t" for b in aes_iv)
            body = """.class public final %(desc)s
.super Ljava/lang/Object;
.source "H.java"

.method private constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static d(Ljava/lang/String;)Ljava/lang/String;
    .locals 8
    :try_start_0
    const/4 v0, 0x0
    invoke-static {p0, v0}, Landroid/util/Base64;->decode(Ljava/lang/String;I)[B
    move-result-object v0
    const-string v1, "AES/CBC/PKCS5Padding"
    invoke-static {v1}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    move-result-object v1
    new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
    const/16 v3, 0x10
    new-array v4, v3, [B
    fill-array-data v4, :array_0
    const-string v5, "AES"
    invoke-direct {v2, v4, v5}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
    new-instance v4, Ljavax/crypto/spec/IvParameterSpec;
    new-array v3, v3, [B
    fill-array-data v3, :array_1
    invoke-direct {v4, v3}, Ljavax/crypto/spec/IvParameterSpec;-><init>([B)V
    const/4 v3, 0x2
    invoke-virtual {v1, v3, v2, v4}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V
    invoke-virtual {v1, v0}, Ljavax/crypto/Cipher;->doFinal([B)[B
    move-result-object v0
    new-instance v1, Ljava/lang/String;
    const-string v2, "UTF-8"
    invoke-direct {v1, v0, v2}, Ljava/lang/String;-><init>([BLjava/lang/String;)V
    :try_end_0
    .catch Ljava/lang/Exception; {:try_start_0 .. :try_end_0} :catch_0
    return-object v1
    :catch_0
    move-exception v0
    return-object p0

    :array_0
    .array-data 1
        %(key_bytes)s
    .end array-data

    :array_1
    .array-data 1
        %(iv_bytes)s
    .end array-data
.end method
""" % {"desc": desc, "key_bytes": key_bytes, "iv_bytes": iv_bytes}
        else:
            body = """.class public final %(desc)s
.super Ljava/lang/Object;
.source "H.java"

.method private constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static d([I)Ljava/lang/String;
    .locals 5
    array-length v1, p0
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0, v1}, Ljava/lang/StringBuilder;-><init>(I)V
    const/4 v2, 0x0
    :goto_0
    if-ge v2, v1, :cond_0
    aget v3, p0, v2
    xor-int/2addr v3, v2
    const v4, 0x%(key)x
    xor-int/2addr v3, v4
    int-to-char v3, v3
    invoke-virtual {v0, v3}, Ljava/lang/StringBuilder;->append(C)Ljava/lang/StringBuilder;
    add-int/lit8 v2, v2, 0x1
    goto :goto_0
    :cond_0
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    return-object v0
.end method
""" % {"desc": desc, "key": key}
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)
        return desc, key

    def _encrypt_string(self, value, key, mode="xor", aes_key=None, aes_iv=None):
        if len(value) > 4096 or any(ord(c) > 0xffff for c in value):
            return None
        if mode == "aes":
            try:
                import base64
                data = value.encode("utf-8")
                pad_len = 16 - (len(data) % 16)
                data = data + bytes([pad_len]) * pad_len
                try:
                    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
                    enc = Cipher(algorithms.AES(aes_key), modes.CBC(aes_iv)).encryptor()
                    ct = enc.update(data) + enc.finalize()
                except Exception:
                    from Crypto.Cipher import AES
                    ct = AES.new(aes_key, AES.MODE_CBC, aes_iv).encrypt(data)
                return base64.b64encode(ct).decode("ascii")
            except Exception:
                return None
        return [(ord(c) ^ key ^ (i & 0xffff)) & 0xffff for i, c in enumerate(value)]

    def _transform_method(self, block, caller, helper, key, rng, options):
        method_line = block[0]
        is_static = " static " in method_line or method_line.rstrip().endswith(" static")
        if " abstract " in method_line or " native " in method_line:
            return block
        out = [method_line]
        wrappers = []
        wrapper_names = set()
        enc_mode = options.get("string_mode", "xor")
        aes_key = options.get("aes_key")
        aes_iv = options.get("aes_iv")
        payloads = []
        for line in block[1:]:
            if (options["strings"] and self.dex_strings < self.dex_string_cap):
                m = CONST_RE.match(line)
                if m and helper:
                    indent, reg, raw = m.groups()
                    value = _unescape_smali(raw)
                    enc = self._encrypt_string(value, key, enc_mode, aes_key, aes_iv) if value is not None else None
                    reg_num = -1
                    if reg.startswith('v') and reg[1:].isdigit():
                        reg_num = int(reg[1:])
                    elif reg.startswith('p') and reg[1:].isdigit():
                        # p regs map to high v regs; only safe when we know it's low, skip to be safe
                        reg_num = 999
                    if enc is not None and (enc_mode == "aes" or reg_num <= 15):
                        if enc_mode == "aes":
                            out.append('%sconst-string/jumbo %s, "%s"' % (indent, reg, _escape_smali(enc)))
                            out.append('%sinvoke-static/range {%s .. %s}, %s->d(Ljava/lang/String;)Ljava/lang/String;' % (indent, reg, reg, helper))
                            out.append('%smove-result-object %s' % (indent, reg))
                        else:
                            n = len(enc)
                            arr_label = "enc_%d_%d" % (self.total_strings, self.dex_strings)
                            out.append('%sconst %s, 0x%x' % (indent, reg, n))
                            out.append('%snew-array %s, %s, [I' % (indent, reg, reg))
                            out.append('%sfill-array-data %s, :%s' % (indent, reg, arr_label))
                            out.append('%sinvoke-static/range {%s .. %s}, %s->d([I)Ljava/lang/String;' % (indent, reg, reg, helper))
                            out.append('%smove-result-object %s' % (indent, reg))
                            payloads.append((arr_label, enc))
                        self.total_strings += 1
                        self.dex_strings += 1
                        continue
            if (options["callsite"] and self.total_wrappers < 500 and
                    self.dex_wrappers < self.dex_wrapper_cap and
                    self.dex_extra_methods < self.dex_extra_method_cap):
                m = INVOKE_RE.match(line)
                if m and helper:
                    indent, kind, rng_suffix, regs, target, name, proto = m.groups()
                    if not name.startswith("<"):
                        parts = _split_proto(proto)
                        if parts:
                            params, inner, ret = parts
                            target_path = target[1:-1]
                            caller_path = caller[1:-1]
                            target_pkg = target_path.rsplit('/', 1)[0] if '/' in target_path else ''
                            caller_pkg = caller_path.rsplit('/', 1)[0] if '/' in caller_path else ''
                            allowed = True
                            if kind == "direct" and target != caller:
                                allowed = False
                            if kind in ("virtual", "interface"):
                                if (not target_path.startswith(("java/", "android/", "androidx/", "kotlin/", "dalvik/"))) and target_pkg != caller_pkg:
                                    allowed = False
                            total = _param_regs(params) + (0 if kind == "static" else 1)
                            if allowed and total <= 255:
                                if kind == "static":
                                    wdesc = "(" + inner + ")" + ret
                                else:
                                    wdesc = "(" + target + inner + ")" + ret
                                wname = "w" + rng.randrange(0x10000, 0xffffff).to_bytes(4, "big").hex()
                                while wname in wrapper_names:
                                    wname = "w" + rng.randrange(0x10000, 0xffffff).to_bytes(4, "big").hex()
                                wrapper_names.add(wname)
                                plist = ["p%d" % i for i in range(total)]
                                wregs = ("p0 .. p%d" % (total - 1)) if total > 5 else ", ".join(plist)
                                wkind = "invoke-" + kind + ("/range" if total > 5 else "")
                                body = ["", ".method private static %s(%s)%s" % (wname, wdesc[1:wdesc.find(')')], ret)]
                                rop = _result_op(ret)
                                body.append("    .locals %d" % (0 if rop is None else 1))
                                body.append("    %s {%s}, %s->%s%s" % (wkind, wregs, target, name, proto))
                                if rop:
                                    body.append("    %s v0" % rop)
                                body.append("    %s" % _return_op(ret))
                                body.append(".end method")
                                wrappers.extend(body)
                                call_kind = "invoke-static" + ("/range" if (rng_suffix or total > 5) else "")
                                out.append("%s%s {%s}, %s->%s(%s)%s" % (
                                    indent, call_kind, regs, caller, wname, wdesc[1:wdesc.find(')')], ret))
                                self.total_wrappers += 1
                                self.dex_wrappers += 1
                                self.dex_extra_methods += 1
                                continue
            out.append(line)
        # out already includes .end method (appended in loop)
        end_line = out.pop() if out and out[-1].strip() == ".end method" else ".end method"
        if payloads:
            for label, values in payloads:
                out.append('    :%s' % label)
                out.append('    .array-data 4')
                for v in values:
                    vv = int(v) & 0xffffffff
                    if vv >= 0x80000000:
                        vv -= 0x100000000
                    out.append('        %d' % vv)
                out.append('    .end array-data')
        out.append(end_line)
        if wrappers:
            while out and out[-1].strip() == "":
                out.pop()
            out.extend(wrappers)
            out.append("")
        return out

    def _transform_field(self, line, helper, key, rng, options):
        m = FIELD_LIT_RE.match(line)
        if not m or not helper or not options.get("strings"):
            return line, None
        if self.dex_strings >= self.dex_string_cap:
            return line, None
        indent, decl, raw = m.groups()
        parsed = self._parse_field_def(".field " + decl.strip())
        if not parsed:
            return line, None
        member, field_type, access = parsed
        if field_type != "Ljava/lang/String;" or "static" not in access.split():
            return line, None
        value = _unescape_smali(raw)
        if value is None:
            return line, None
        enc_mode = options.get("string_mode", "xor")
        enc = self._encrypt_string(value, key, enc_mode, options.get("aes_key"), options.get("aes_iv"))
        if enc is None:
            return line, None
        label = None
        if enc_mode != "aes":
            label = "fsv_%d" % self.field_seq
            self.field_seq += 1
        self.total_strings += 1
        self.dex_strings += 1
        return "%s.field %s" % (indent, decl.strip()), (member, field_type, enc, label)

    def _field_init_code(self, owner, init, helper, options, indent):
        member, field_type, enc, label = init
        mode = options.get("string_mode", "xor")
        if mode == "aes":
            code = [
                '%sconst-string/jumbo v0, "%s"' % (indent, _escape_smali(enc)),
                '%sinvoke-static {v0}, %s->d(Ljava/lang/String;)Ljava/lang/String;' % (indent, helper),
                '%smove-result-object v0' % indent,
                '%ssput-object v0, %s->%s:%s' % (indent, owner, member, field_type),
            ]
            return code, None
        code = [
            '%sconst/16 v0, 0x%x' % (indent, len(enc)),
            '%snew-array v0, v0, [I' % indent,
            '%sfill-array-data v0, :%s' % (indent, label),
            '%sinvoke-static {v0}, %s->d([I)Ljava/lang/String;' % (indent, helper),
            '%smove-result-object v0' % indent,
            '%ssput-object v0, %s->%s:%s' % (indent, owner, member, field_type),
        ]
        return code, (label, enc)

    @staticmethod
    def _field_payload_lines(payloads, indent):
        lines = []
        for label, enc in payloads:
            lines.append('%s:%s' % (indent, label))
            lines.append('%s.array-data 4' % indent)
            for v in enc:
                vv = int(v) & 0xffffffff
                if vv >= 0x80000000:
                    vv -= 0x100000000
                lines.append('%s    %d' % (indent, vv))
            lines.append('%s.end array-data' % indent)
        return lines

    def _inject_field_inits(self, block, pending, owner, helper, options):
        locals_idx = -1
        locals_n = 0
        indent = "    "
        for idx, line in enumerate(block):
            m = LOCALS_RE.match(line)
            if m:
                locals_idx = idx
                indent = m.group(1)
                locals_n = int(m.group(2))
                break
        if locals_idx < 0:
            block.insert(1, "    .locals 1")
            block.insert(2, "    return-void")
            locals_idx = 1
            indent = "    "
            locals_n = 1
        code = []
        payloads = []
        for init in pending:
            part, payload = self._field_init_code(owner, init, helper, options, indent)
            code.extend(part)
            if payload:
                payloads.append(payload)
        if locals_n < 1:
            block[locals_idx] = "%s.locals 1" % indent
        block[locals_idx + 1:locals_idx + 1] = code
        if payloads:
            end_idx = len(block)
            for idx, ln in enumerate(block):
                if idx > locals_idx and ln.strip() == ".end method":
                    end_idx = idx
                    break
            block[end_idx:end_idx] = self._field_payload_lines(payloads, indent)
        return block

    def _new_clinit_block(self, pending, owner, helper, options):
        code = []
        payloads = []
        for init in pending:
            part, payload = self._field_init_code(owner, init, helper, options, "    ")
            code.extend(part)
            if payload:
                payloads.append(payload)
        block = [
            ".method static constructor <clinit>()V",
            "    .locals 1",
        ]
        block.extend(code)
        block.append("    return-void")
        block.extend(self._field_payload_lines(payloads, "    "))
        block.append(".end method")
        return block

    def _control_flow(self, block, rng, remaining):
        if remaining[0] <= 0 or len(block) > 12000:
            return block
        ml = block[0]
        lp = ml.find('(')
        rp = ml.find(')', lp + 1) if lp >= 0 else -1
        if lp < 0 or rp < 0:
            return block
        parts = _split_proto(ml[lp:rp + 1] + 'V')
        if not parts:
            return block
        ins_size = _param_regs(parts[0]) + (0 if _is_static_method(ml) else 1)
        reg_line = None
        reg_idx = -1
        pub_locals = False
        for idx in range(1, len(block)):
            st = block[idx].strip()
            if st == '.end method':
                break
            m = LOCALS_RE.match(block[idx])
            if m:
                reg_line = m
                reg_idx = idx
                pub_locals = True
                break
            m = REGISTERS_RE.match(block[idx])
            if m:
                reg_line = m
                reg_idx = idx
                pub_locals = False
                break
        if reg_line is None:
            return block
        declared = int(reg_line.group(2))
        if pub_locals:
            locals_n = declared
            total_regs = declared + ins_size
        else:
            total_regs = declared
            locals_n = declared - ins_size
        if locals_n < 0 or total_regs > 255:
            return block

        payload_starters = ('.array-data', '.packed-switch', '.sparse-switch')
        existing_labels = set()
        payload_labels = set()
        for idx in range(1, len(block)):
            st = block[idx].strip()
            if st.startswith(':'):
                name = st[1:].split()[0]
                if name:
                    existing_labels.add(name)

        used_local = set()
        range_re = re.compile(r'\{v(\d+)\s*\.\.\s*v(\d+)\}')
        reg_re = re.compile(r'\bv(\d+)\b')
        for idx in range(1, len(block)):
            st = block[idx].strip()
            if st == '.end method':
                break
            if idx == reg_idx or st.startswith('.') or st.startswith(':'):
                continue
            for rm in range_re.finditer(st):
                lo, hi = int(rm.group(1)), int(rm.group(2))
                for k in range(lo, min(hi, locals_n - 1) + 1):
                    used_local.add(k)
            for gm in reg_re.finditer(st):
                k = int(gm.group(1))
                if k < locals_n:
                    used_local.add(k)

        conservative_used = set(used_local)
        for k in used_local:
            conservative_used.add(k + 1)
            conservative_used.add(k - 1)
        add_local = pub_locals and (total_regs + 1 <= 16) and (locals_n <= 255)
        scratch = None
        if add_local:
            scratch = locals_n
        else:
            spare = [k for k in range(min(locals_n, 256)) if k not in conservative_used]
            if spare:
                scratch = rng.choice(spare)
        scratch_ok = scratch is not None

        base_indent = reg_line.group(1)
        indent = base_indent

        for idx in range(1, len(block)):
            st = block[idx].strip()
            if st.startswith(':'):
                jxt = idx + 1
                while jxt < len(block) and block[jxt].strip() == '':
                    jxt += 1
                if jxt < len(block) and block[jxt].strip().split()[0] in payload_starters:
                    payload_labels.add(idx)

        counter = [0]

        def gen_label(tag):
            counter[0] += 1
            for _ in range(64):
                name = "cf_%s_%d_%04x" % (tag, counter[0], rng.randrange(0, 0x10000))
                if name not in existing_labels:
                    existing_labels.add(name)
                    return name
            name = "cf_%s_%d" % (tag, counter[0])
            existing_labels.add(name)
            return name

        def junk_lines():
            lines = []
            a = rng.randrange(0, 0x7fff)
            b = rng.randrange(-128, 128)
            lines.append("%sconst/16 v%d, 0x%x" % (indent, scratch, a))
            lines.append("%sxor-int/lit8 v%d, v%d, %d" % (indent, scratch, scratch, b))
            lines.append("%ssub-int v%d, v%d, v%d" % (indent, scratch, scratch, scratch))
            for _ in range(rng.randrange(1, 5)):
                op = rng.randrange(0, 8)
                if op == 0:
                    lines.append("%sadd-int v%d, v%d, v%d" % (indent, scratch, scratch, scratch))
                elif op == 1:
                    lines.append("%sxor-int v%d, v%d, v%d" % (indent, scratch, scratch, scratch))
                elif op == 2:
                    lines.append("%smul-int v%d, v%d, v%d" % (indent, scratch, scratch, scratch))
                elif op == 3:
                    lines.append("%ssub-int v%d, v%d, v%d" % (indent, scratch, scratch, scratch))
                elif op == 4:
                    lines.append("%sor-int v%d, v%d, v%d" % (indent, scratch, scratch, scratch))
                elif op == 5:
                    lines.append("%sand-int v%d, v%d, v%d" % (indent, scratch, scratch, scratch))
                elif op == 6:
                    lines.append("%sadd-int/lit8 v%d, v%d, %d" % (indent, scratch, scratch, rng.randrange(-128, 128)))
                else:
                    lines.append("%sshl-int/lit8 v%d, v%d, %d" % (indent, scratch, scratch, rng.randrange(0, 8)))
            return lines

        def opaque_lines():
            lbl = gen_label("op")
            a = rng.randrange(0, 0x7fff)
            b = rng.randrange(-128, 128)
            lines = [
                "%sconst/16 v%d, 0x%x" % (indent, scratch, a),
                "%sxor-int/lit8 v%d, v%d, %d" % (indent, scratch, scratch, b),
                "%ssub-int v%d, v%d, v%d" % (indent, scratch, scratch, scratch),
            ]
            if rng.random() < 0.5:
                lines.append("%sif-eqz v%d, :%s" % (indent, scratch, lbl))
                lines.extend(junk_lines())
                lines.append("%s:%s" % (indent, lbl))
            else:
                lines.append("%sif-nez v%d, :%s" % (indent, scratch, lbl))
                lines.extend(junk_lines())
                lines.append("%s:%s" % (indent, lbl))
            return lines

        ann_depth = 0
        payload_depth = 0
        code_start = -1
        if_indices = []
        candidates = []
        for idx in range(1, len(block)):
            raw = block[idx]
            st = raw.strip()
            if st == '.end method':
                break
            if ann_depth > 0:
                if st.startswith('.annotation') or st.startswith('.subannotation'):
                    ann_depth += 1
                elif st.startswith('.end annotation') or st.startswith('.end subannotation'):
                    ann_depth -= 1
                continue
            if st.startswith('.annotation') or st.startswith('.subannotation'):
                ann_depth = 1
                continue
            if payload_depth > 0:
                if st in ('.end array-data', '.end packed-switch', '.end sparse-switch'):
                    payload_depth -= 1
                continue
            if st and st.split()[0] in payload_starters:
                payload_depth = 1
                continue
            if st == '' or st.startswith('#') or st.startswith('.'):
                continue
            if st.startswith(':'):
                continue
            if code_start < 0:
                code_start = idx
            m = IF_RE.match(raw)
            if m:
                if_indices.append((idx, m))
            is_invoke = st.startswith('invoke-') or st.startswith('filled-new-array')
            is_term = (st.startswith('return') or st.startswith('throw') or st.startswith('goto')
                       or st.startswith('packed-switch') or st.startswith('sparse-switch'))
            jxt = idx + 1
            saw_payload = False
            while jxt < len(block):
                nxt = block[jxt].strip()
                if (nxt == '' or nxt.startswith('#') or nxt.startswith('.line')
                        or nxt.startswith('.local') or nxt.startswith('.end local')
                        or nxt.startswith('.restart local')):
                    jxt += 1
                    continue
                if nxt.startswith(':'):
                    if jxt in payload_labels:
                        saw_payload = True
                    jxt += 1
                    continue
                break
            next_tok = block[jxt].strip() if jxt < len(block) else ''
            if next_tok and next_tok.split()[0] in payload_starters:
                saw_payload = True
            bad_next = next_tok.startswith('move-result') or saw_payload
            if not is_invoke and not is_term and not bad_next:
                candidates.append(idx + 1)

        prologue = []
        insert_map = {}
        invert_map = {}
        budget = remaining[0]
        used = 0
        if scratch_ok and code_start >= 0 and budget - used > 0 and rng.random() < 0.95:
            prologue = opaque_lines()
            used += 1
        if if_indices and budget - used > 0:
            picks = list(if_indices)
            rng.shuffle(picks)
            k = min(len(picks), 2 + rng.randrange(0, 3))
            for idx, m in picks[:k]:
                if budget - used <= 0:
                    break
                cond = m.group(2)
                inv = IF_INVERSE.get(cond)
                if not inv:
                    continue
                m_indent = m.group(1)
                skip_lbl = gen_label("skip")
                repl = ["%sif-%s %s, :%s" % (m_indent, inv, m.group(3), skip_lbl)]
                if scratch_ok:
                    repl.extend(junk_lines())
                repl.append("%sgoto/32 :%s" % (m_indent, m.group(4).lstrip(':')))
                repl.append("%s:%s" % (m_indent, skip_lbl))
                invert_map[idx] = repl
                used += 1
        if scratch_ok and candidates and budget - used > 0:
            picks = list(candidates)
            rng.shuffle(picks)
            k = min(len(picks), 2 + rng.randrange(0, 3))
            for idx in picks[:k]:
                if budget - used <= 0:
                    break
                insert_map[idx] = opaque_lines()
                used += 1
        if used == 0:
            return block

        out = []
        for idx, raw in enumerate(block):
            if idx == code_start and prologue:
                out.extend(prologue)
            if idx in insert_map:
                out.extend(insert_map[idx])
            if idx == reg_idx and add_local:
                out.append("%s.locals %d" % (base_indent, locals_n + 1))
            elif idx in invert_map:
                out.extend(invert_map[idx])
            else:
                out.append(raw)
        remaining[0] -= used
        return out

    @staticmethod
    def _parse_method_def(line):
        body = line.strip()[len(".method "):].strip()
        parts = body.split()
        for index, token in enumerate(parts):
            pos = token.find("(")
            if pos > 0:
                return token[:pos], token[pos:], " ".join(parts[:index])
        return None

    @staticmethod
    def _parse_field_def(line):
        body = line.strip()[len(".field "):].strip()
        parts = body.split()
        for index, token in enumerate(parts):
            if token.startswith('"') or ":" not in token:
                continue
            name, field_type = token.split(":", 1)
            return name, field_type, " ".join(parts[:index])
        return None

    @staticmethod
    def _replace_def_name(line, keyword, new_name):
        indent = line[:len(line) - len(line.lstrip())]
        parts = line.strip()[len(keyword) + 1:].strip().split()
        for index, token in enumerate(parts):
            pos = token.find("(")
            if keyword == ".method" and pos > 0:
                parts[index] = new_name + token[pos:]
                break
            if keyword == ".field" and ":" in token and not token.startswith('"'):
                parts[index] = new_name + token[token.find(":"):]
                break
        return indent + keyword + " " + " ".join(parts)

    @staticmethod
    def _fresh_member_name(prefix, used, rng):
        while True:
            name = prefix + rng.randrange(0x1000, 0xffffff).to_bytes(3, "big").hex()
            if name not in used:
                used.add(name)
                return name

    def _rename_private_members(self, smali_root, rng, scope=""):
        files = []
        for dirpath, _dirs, names in os.walk(smali_root):
            for name in names:
                if not name.endswith(".smali"):
                    continue
                path = os.path.join(dirpath, name)
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    lines = fh.read().splitlines()
                owner = None
                for line in lines:
                    if line.startswith(".class "):
                        match = re.search(r'(L[^;\s]+;)', line)
                        if match:
                            owner = match.group(1)
                        break
                if owner:
                    files.append((path, owner, lines))

        methods = {}
        fields = {}
        scope_prefix = "L" + scope.replace(".", "/") + "/" if scope else ""
        for _path, owner, lines in files:
            if scope_prefix:
                in_scope = owner.startswith(scope_prefix)
            else:
                in_scope = not owner.startswith((
                    "Ljava/", "Ljavax/", "Landroid/", "Landroidx/", "Lkotlin/",
                    "Lkotlinx/", "Ldalvik/", "Lorg/", "Lcom/google/",
                ))
            method_names = set()
            field_names = set()
            private_methods = []
            private_fields = []
            for line in lines:
                stripped = line.strip()
                if stripped.startswith(".method "):
                    parsed = self._parse_method_def(stripped)
                    if not parsed:
                        continue
                    member, proto, access = parsed
                    method_names.add(member)
                    flags = access.split()
                    if in_scope and "private" in flags and "native" not in flags and not member.startswith("<"):
                        private_methods.append((member, proto))
                elif stripped.startswith(".field "):
                    parsed = self._parse_field_def(stripped)
                    if not parsed:
                        continue
                    member, field_type, access = parsed
                    field_names.add(member)
                    if in_scope and "private" in access.split():
                        private_fields.append((member, field_type))
            used_methods = set(method_names)
            for member, proto in private_methods:
                methods[(owner, member, proto)] = self._fresh_member_name("m", used_methods, rng)
            used_fields = set(field_names)
            for member, field_type in private_fields:
                fields[(owner, member, field_type)] = self._fresh_member_name("f", used_fields, rng)

        if not methods and not fields:
            return
        ref_re = re.compile(r'(L[^;\s]+;)->([\w$<>]+)(\([^)]*\)\S+|:[^\s,]+)')
        owner_path = {owner: path for path, owner, _lines in files}
        external_methods = set()
        external_fields = set()
        for path, _owner, lines in files:
            for line in lines:
                for match in ref_re.finditer(line):
                    ref_owner, ref_name, suffix = match.groups()
                    if suffix.startswith("("):
                        key = (ref_owner, ref_name, suffix)
                        if key in methods and owner_path.get(ref_owner) != path:
                            external_methods.add(key)
                    else:
                        key = (ref_owner, ref_name, suffix[1:])
                        if key in fields and owner_path.get(ref_owner) != path:
                            external_fields.add(key)
        methods = {key: value for key, value in methods.items() if key not in external_methods}
        fields = {key: value for key, value in fields.items() if key not in external_fields}
        for path, owner, lines in files:
            out = []
            for line in lines:
                stripped = line.strip()
                if stripped.startswith(".method "):
                    parsed = self._parse_method_def(stripped)
                    if parsed:
                        member, proto, _access = parsed
                        renamed = methods.get((owner, member, proto))
                        if renamed:
                            line = self._replace_def_name(line, ".method", renamed)
                elif stripped.startswith(".field "):
                    parsed = self._parse_field_def(stripped)
                    if parsed:
                        member, field_type, _access = parsed
                        renamed = fields.get((owner, member, field_type))
                        if renamed:
                            line = self._replace_def_name(line, ".field", renamed)

                def replace_ref(match):
                    ref_owner, ref_name, suffix = match.groups()
                    if suffix.startswith("("):
                        new_name = methods.get((ref_owner, ref_name, suffix))
                    else:
                        new_name = fields.get((ref_owner, ref_name, suffix[1:]))
                    return "%s->%s%s" % (ref_owner, new_name, suffix) if new_name else match.group(0)

                out.append(ref_re.sub(replace_ref, line))
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(out) + "\n")
        self.log("Rename member privat: method=%d field=%d" % (len(methods), len(fields)))

    def obfuscate(self, dex_path, out_path, tag, strings=True, flow=True, callsite=True, rename=False, rename_scope="", string_mode="xor"):
        root = os.path.join(self.work, "obf_" + re.sub(r'[^A-Za-z0-9_.-]', '_', tag))
        if os.path.exists(root):
            shutil.rmtree(root)
        smali_root = os.path.join(root, "smali")
        os.makedirs(smali_root, exist_ok=True)
        self._smali("baksmali", dex_path, smali_root)
        rng = random.Random(0x5A4F0000 ^ sum(ord(c) for c in tag))
        with open(dex_path, "rb") as fh:
            header = fh.read(112)
        if len(header) >= 0x5c:
            type_ids = struct.unpack_from("<I", header, 0x40)[0]
            proto_ids = struct.unpack_from("<I", header, 0x48)[0]
            method_ids = struct.unpack_from("<I", header, 0x58)[0]
        else:
            type_ids = proto_ids = method_ids = 65536
        helper = None
        key = 0
        self.dex_strings = 0
        self.dex_wrappers = 0
        self.dex_wrapper_cap = 0
        self.dex_string_cap = 0
        self.dex_extra_methods = 0
        self.dex_extra_method_cap = 0
        self.field_seq = 0
        enc_mode = (string_mode or "xor").lower().strip()
        if enc_mode not in ("xor", "aes"):
            enc_mode = "xor"
        aes_key = bytes(rng.randrange(0, 256) for _ in range(16)) if enc_mode == "aes" else None
        aes_iv = bytes(rng.randrange(0, 256) for _ in range(16)) if enc_mode == "aes" else None
        options = {"strings": strings, "callsite": callsite, "string_mode": enc_mode,
                   "aes_key": aes_key, "aes_iv": aes_iv}
        if strings or callsite:
            # Method/proto/type indices are 16-bit; never overflow a near-full dex.
            method_room = max(0, 65536 - method_ids)
            proto_room = max(0, 65536 - proto_ids)
            if method_room >= 2 and proto_room > 0 and type_ids < 65536:
                helper, key = self._helper(smali_root, rng, enc_mode)
                self.dex_wrapper_cap = min(500 - self.total_wrappers,
                                           method_room - 2, max(0, proto_room - 2))
                self.dex_extra_method_cap = max(0, method_room - 2)
                self.dex_string_cap = 10**9 if strings else 0
        remaining = [500000]
        if helper and (strings or callsite):
            skip = os.sep + helper[1:-1].replace('/', os.sep) + ".smali"
            for dirpath, _dirs, files in os.walk(smali_root):
                for fn in files:
                    if not fn.endswith(".smali"):
                        continue
                    path = os.path.join(dirpath, fn)
                    if path.endswith(skip):
                        continue
                    with open(path, "r", encoding="utf-8", errors="replace") as fh:
                        lines = fh.read().splitlines()
                    caller = None
                    for line in lines:
                        if line.startswith(".class "):
                            m = re.search(r'(L[^;\s]+;)', line)
                            if m:
                                caller = m.group(1)
                            break
                    if not caller:
                        continue
                    has_clinit = False
                    for line in lines:
                        if METHOD_RE.match(line):
                            m_name, m_proto, _acc = self._parse_method_def(line)
                            if m_name == "<clinit>" and m_proto == "()V":
                                has_clinit = True
                                break
                    can_new_clinit = (not has_clinit and
                                      self.dex_extra_methods < self.dex_extra_method_cap)
                    transformed = []
                    field_inits = []
                    for line in lines:
                        new_line, field_init = self._transform_field(line, helper, key, rng, options)
                        if field_init is not None and not has_clinit and not can_new_clinit:
                            transformed.append(line)
                            continue
                        if field_init is not None:
                            field_inits.append(field_init)
                        transformed.append(new_line)
                    out = []
                    injected_clinit = False
                    i = 0
                    total = len(transformed)
                    while i < total:
                        line = transformed[i]
                        if METHOD_RE.match(line):
                            j = i + 1
                            while j < total and not transformed[j].strip().startswith(".end method"):
                                j += 1
                            if j >= total:
                                out.extend(transformed[i:])
                                break
                            block = transformed[i:j + 1]
                            block = self._transform_method(block, caller, helper, key, rng, options)
                            if flow:
                                block = self._control_flow(block, rng, remaining)
                            m_name, m_proto, _acc = self._parse_method_def(line)
                            if (m_name == "<clinit>" and m_proto == "()V"
                                    and field_inits and not injected_clinit):
                                block = self._inject_field_inits(block, field_inits, caller, helper, options)
                                injected_clinit = True
                            out.extend(block)
                            i = j + 1
                        else:
                            out.append(line)
                            i += 1
                    if field_inits and not injected_clinit and can_new_clinit:
                        insert_at = len(out)
                        for idx, ln in enumerate(out):
                            st = ln.strip()
                            if st.startswith(".source") or st.startswith(".end class"):
                                insert_at = idx
                                break
                        out[insert_at:insert_at] = self._new_clinit_block(
                            field_inits, caller, helper, options)
                        self.dex_extra_methods += 1
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write("\n".join(out) + "\n")
        backup = None
        if rename:
            backup = root + "_pre_rename"
            shutil.rmtree(backup, ignore_errors=True)
            shutil.copytree(smali_root, backup)
            self._rename_private_members(smali_root, rng, rename_scope)
        try:
            self._smali("assemble", root, out_path)
        except RuntimeError:
            if not rename or not backup:
                raise
            shutil.rmtree(smali_root)
            shutil.copytree(backup, smali_root)
            self._smali("assemble", root, out_path)
            self.log("DEX %s: rename dilewati karena batas dex" % tag)
            rename = False
        finally:
            if backup:
                shutil.rmtree(backup, ignore_errors=True)
        if not os.path.isfile(out_path) or os.path.getsize(out_path) < 112:
            raise RuntimeError("SmaliTool assemble tidak menghasilkan dex")
        self.log("DEX %s: string=%d callsite=%d flow=%s rename=%s" % (
            tag, self.total_strings, self.total_wrappers,
            "ya" if flow else "tidak", "ya" if rename else "tidak"))
