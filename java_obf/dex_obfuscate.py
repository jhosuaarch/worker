#!/usr/bin/env python3
import os
import random
import re
import shutil
import struct
import subprocess

CONST_RE = re.compile(r'^(\s*)const-string(?:/jumbo)?\s+([vp]\d+)\s*,\s*"((?:[^"\\]|\\.)*)"\s*$')
INVOKE_RE = re.compile(
    r'^(\s*)invoke-(virtual|static|interface|direct)(/range)?\s+\{([^}]*)\}\s*,\s*'
    r'(L[^;]+;)->([^(\s]+)(\([^)]*\)\S+)\s*$'
)
METHOD_RE = re.compile(r'^\s*\.method\s+(.*)$')
LOCALS_RE = re.compile(r'^(\s*)\.locals\s+(\d+)\s*$')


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

    def _smali(self, command, src, dst):
        res = subprocess.run(
            [self.java, "-Xmx2g", "-cp", self.tool_cp, "SmaliTool", command, src, dst],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if res.returncode != 0:
            raise RuntimeError("SmaliTool %s gagal: %s" % (command, (res.stdout or "")[-4000:]))

    def _helper(self, smali_root, rng):
        pkg = "sv4" + rng.randrange(0x10000, 0xfffff).to_bytes(4, "big").hex()
        cls = "H" + rng.randrange(0x100000, 0xffffff).to_bytes(4, "big").hex()
        desc = "L%s/%s;" % (pkg, cls)
        key = rng.randrange(1, 0x7fff)
        path = os.path.join(smali_root, pkg, cls + ".smali")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        body = """.class public final %(desc)s
.super Ljava/lang/Object;
.source "H.java"

.method private constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static d(Ljava/lang/String;)Ljava/lang/String;
    .locals 5
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {p0}, Ljava/lang/String;->length()I
    move-result v1
    const/4 v2, 0x0
    :goto_0
    if-ge v2, v1, :cond_0
    invoke-virtual {p0, v2}, Ljava/lang/String;->charAt(I)C
    move-result v3
    xor-int/2addr v3, v2
    xor-int/lit16 v3, v3, 0x%(key)x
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

    def _encrypt_string(self, value, key):
        if len(value) > 4096 or any(ord(c) > 0xffff for c in value):
            return None
        enc = ''.join(chr((ord(c) ^ key ^ (i & 0xffff)) & 0xffff)
                      for i, c in enumerate(value))
        return enc

    def _transform_method(self, block, caller, helper, key, rng, options):
        method_line = block[0]
        is_static = " static " in method_line or method_line.rstrip().endswith(" static")
        if " abstract " in method_line or " native " in method_line:
            return block
        out = [method_line]
        wrappers = []
        wrapper_names = set()
        for line in block[1:]:
            if (options["strings"] and self.total_strings < 1200 and
                    self.dex_strings < self.dex_string_cap):
                m = CONST_RE.match(line)
                if m and helper:
                    indent, reg, raw = m.groups()
                    value = _unescape_smali(raw)
                    enc = self._encrypt_string(value, key) if value is not None else None
                    if enc is not None:
                        out.append('%sconst-string/jumbo %s, "%s"' % (indent, reg, _escape_smali(enc)))
                        out.append('%sinvoke-static/range {%s .. %s}, %s->d(Ljava/lang/String;)Ljava/lang/String;' % (indent, reg, reg, helper))
                        out.append('%smove-result-object %s' % (indent, reg))
                        self.total_strings += 1
                        self.dex_strings += 1
                        continue
            if (options["callsite"] and self.total_wrappers < 500 and
                    self.dex_wrappers < self.dex_wrapper_cap):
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
                                continue
            out.append(line)
        if wrappers:
            while out and out[-1].strip() == "":
                out.pop()
            out.extend(wrappers)
            out.append("")
        return out

    def _control_flow(self, block, rng, remaining):
        if remaining[0] <= 0:
            return block
        out = [block[0]]
        locals_line = None
        locals_idx = -1
        insert_at = -1
        ann_depth = 0
        i = 1
        while i < len(block):
            line = block[i]
            stripped = line.strip()
            if stripped == ".end method":
                break
            if ann_depth > 0:
                if stripped.startswith(".annotation") or stripped.startswith(".subannotation"):
                    ann_depth += 1
                elif stripped.startswith(".end annotation") or stripped.startswith(".end subannotation"):
                    ann_depth -= 1
                    if ann_depth == 0:
                        insert_at = i
                i += 1
                continue
            if stripped.startswith(".annotation") or stripped.startswith(".subannotation"):
                ann_depth = 1
                i += 1
                continue
            if stripped.startswith("."):
                m = LOCALS_RE.match(line)
                if m:
                    locals_line = m
                    locals_idx = i
                insert_at = i
                i += 1
                continue
            if stripped == "":
                i += 1
                continue
            break
        if not locals_line or insert_at < 0:
            return block
        if insert_at < locals_idx:
            insert_at = locals_idx
        n = int(locals_line.group(2))
        if n > 255:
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
        if n + ins_size + 1 > 16:
            return block
        indent = locals_line.group(1)
        reg = n
        label = "sv4_%08x" % rng.randrange(1, 0xffffffff)
        block[locals_idx] = "%s.locals %d" % (indent, n + 1)
        inject = [
            "%s    const/16 v%d, 0x0" % (indent, reg),
            "%s    if-eqz v%d, :%s" % (indent, reg, label),
            "%s    const/16 v%d, 0x1" % (indent, reg),
            "%s    const/16 v%d, 0x2" % (indent, reg),
            "%s    :%s" % (indent, label),
        ]
        out.extend(block[1:insert_at + 1])
        out.extend(inject)
        out.extend(block[insert_at + 1:])
        remaining[0] -= 1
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

    def obfuscate(self, dex_path, out_path, tag, strings=True, flow=True, callsite=True, rename=False, rename_scope=""):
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
        if strings or callsite:
            # Method/proto/type indices are 16-bit; never overflow a near-full dex.
            method_room = max(0, 65536 - method_ids)
            proto_room = max(0, 65536 - proto_ids)
            if method_room >= 2 and proto_room > 0 and type_ids < 65536:
                helper, key = self._helper(smali_root, rng)
                self.dex_wrapper_cap = min(500 - self.total_wrappers,
                                           method_room - 2, max(0, proto_room - 2))
                self.dex_string_cap = max(0, 1200 - self.total_strings)
        options = {"strings": strings, "callsite": callsite}
        remaining = [80]
        for dirpath, _dirs, files in os.walk(smali_root):
            for fn in files:
                if not fn.endswith(".smali"):
                    continue
                path = os.path.join(dirpath, fn)
                if helper and path.endswith(os.sep + helper[1:-1].replace('/', os.sep) + ".smali"):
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
                out = []
                i = 0
                while i < len(lines):
                    line = lines[i]
                    if METHOD_RE.match(line):
                        j = i + 1
                        while j < len(lines) and not lines[j].strip().startswith(".end method"):
                            j += 1
                        if j >= len(lines):
                            out.extend(lines[i:])
                            break
                        block = lines[i:j + 1]
                        block = self._transform_method(block, caller, helper, key, rng, options)
                        if flow:
                            block = self._control_flow(block, rng, remaining)
                        out.extend(block)
                        i = j + 1
                    else:
                        out.append(line)
                        i += 1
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
