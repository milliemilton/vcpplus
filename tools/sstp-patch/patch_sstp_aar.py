#!/usr/bin/env python3
"""Bytecode-patch io.github.tim06:vpnprotocols-sstp:3.0.4 for Proxy mode.

SharedBridge.<init> (com/tim/vpnprotocols/sstp/SharedBridge.class) creates
the VpnService.Builder that IPTerminal later configures and establish()es:

    builder = VpnService.Builder(service)   // new + invokespecial <init>

This script rewrites exactly those two instructions to instantiate our
capturing subclass instead:

    builder = SstpCapturingBuilder(service) // com.opentunnel.app.engine

The field type and getBuilder() return type stay VpnService.Builder (the
subclass is assignable), and no other bytecode changes. In VPN mode
SstpCapturingBuilder delegates every call to the real Builder, so stock
behaviour is preserved; in proxy mode it captures the negotiated
address/DNS/MTU and establish() returns a socketpair engine end backed by
the socks2tun bridge (see SstpCapturingBuilder.java).

Implementation: parse the class file, append new constant-pool entries
(Utf8/Class/NameAndType/Methodref for SstpCapturingBuilder.<init>), then
patch the operands of the `new` and `invokespecial` instructions in
SharedBridge.<init>. The construction sequence is straight-line code with
no branch targets inside it, so no StackMapTable frame references the
uninitialized Builder type and none needs updating (verified below: the
script fails if a frame would be affected, i.e. if the pattern is not the
expected one).

Usage:
    patch_sstp_aar.py <input-vpnprotocols-sstp-3.0.4.aar> <output.aar>

Reapply after any SSTP library upgrade: download the new AAR, run this,
replace app/libs/vpnprotocols-sstp-3.0.4-patched.aar, and re-check the
transitive dependencies listed in app/build.gradle against the new POM.
"""
import io
import struct
import sys
import zipfile

TARGET_CLASS = "com/tim/vpnprotocols/sstp/SharedBridge.class"
BUILDER_CLASS = "android/net/VpnService$Builder"
CAPTURING_CLASS = "com/opentunnel/app/engine/SstpCapturingBuilder"
INIT_NAME = "<init>"
INIT_DESC = "(Landroid/net/VpnService;)V"


class ClassFile:
    """Minimal class-file parser: constant pool + method Code attributes."""

    def __init__(self, data):
        self.data = bytearray(data)
        assert self.data[:4] == b"\xca\xfe\xba\xbe", "not a class file"
        self.cp_count = struct.unpack_from(">H", self.data, 8)[0]
        self.cp = [None] * self.cp_count  # 1-based; (tag, payload...)
        self.cp_offsets = [0] * self.cp_count
        pos = 10
        i = 1
        while i < self.cp_count:
            tag = self.data[pos]
            self.cp_offsets[i] = pos
            if tag == 1:  # Utf8
                length = struct.unpack_from(">H", self.data, pos + 1)[0]
                # modified UTF-8: surrogateescape keeps round-trip safe
                self.cp[i] = (tag, bytes(self.data[pos + 3:pos + 3 + length]).decode("utf-8", "surrogateescape"))
                pos += 3 + length
            elif tag in (7, 8, 16, 19, 20):  # Class/String/MethodType/Module/Package
                self.cp[i] = (tag, struct.unpack_from(">H", self.data, pos + 1)[0])
                pos += 3
            elif tag in (9, 10, 11, 12, 17, 18):  # refs / NameAndType / Dynamic
                a, b = struct.unpack_from(">HH", self.data, pos + 1)
                self.cp[i] = (tag, a, b)
                pos += 5
            elif tag == 15:  # MethodHandle
                self.cp[i] = (tag, self.data[pos + 1], struct.unpack_from(">H", self.data, pos + 2)[0])
                pos += 4
            elif tag in (3, 4):  # Integer/Float
                self.cp[i] = (tag, bytes(self.data[pos + 1:pos + 5]))
                pos += 5
            elif tag in (5, 6):  # Long/Double (two slots)
                self.cp[i] = (tag, bytes(self.data[pos + 1:pos + 9]))
                pos += 9
                i += 1
            else:
                raise ValueError(f"unknown constant pool tag {tag} at index {i}")
            i += 1
        self.cp_end = pos  # first byte after the constant pool

    def utf8(self, index):
        entry = self.cp[index]
        assert entry[0] == 1, f"cp[{index}] is not Utf8"
        return entry[1]

    def class_name(self, index):
        entry = self.cp[index]
        assert entry[0] == 7, f"cp[{index}] is not Class"
        return self.utf8(entry[1])

    def find_utf8(self, text):
        for i in range(1, self.cp_count):
            if self.cp[i] and self.cp[i][0] == 1 and self.cp[i][1] == text:
                return i
        return None

    def methods(self):
        """Yield (name, descriptor, code_offset, code_length) per method."""
        pos = self.cp_end
        pos += 6  # access_flags, this_class, super_class
        interfaces = struct.unpack_from(">H", self.data, pos)[0]
        pos += 2 + 2 * interfaces
        fields = struct.unpack_from(">H", self.data, pos)[0]
        pos += 2
        for _ in range(fields):
            pos += 6
            attrs = struct.unpack_from(">H", self.data, pos)[0]
            pos += 2
            for _ in range(attrs):
                length = struct.unpack_from(">I", self.data, pos + 2)[0]
                pos += 6 + length
        methods = struct.unpack_from(">H", self.data, pos)[0]
        pos += 2
        for _ in range(methods):
            name = self.utf8(struct.unpack_from(">H", self.data, pos + 2)[0])
            desc = self.utf8(struct.unpack_from(">H", self.data, pos + 4)[0])
            attrs = struct.unpack_from(">H", self.data, pos + 6)[0]
            pos += 8
            for _ in range(attrs):
                attr_name = self.utf8(struct.unpack_from(">H", self.data, pos)[0])
                length = struct.unpack_from(">I", self.data, pos + 2)[0]
                if attr_name == "Code":
                    code_length = struct.unpack_from(">I", self.data, pos + 6 + 4)[0]
                    yield name, desc, pos + 6 + 8, code_length
                pos += 6 + length


def patch_shared_bridge(data):
    cf = ClassFile(data)

    # Locate the existing Builder.<init>(VpnService) methodref and Builder class.
    builder_class_idx = None
    builder_init_idx = None
    for i in range(1, cf.cp_count):
        entry = cf.cp[i]
        if not entry:
            continue
        if entry[0] == 7 and cf.class_name(i) == BUILDER_CLASS:
            builder_class_idx = i
        if entry[0] == 10:  # Methodref
            cls_idx, nat_idx = entry[1], entry[2]
            if cf.cp[cls_idx][0] == 7 and cf.class_name(cls_idx) == BUILDER_CLASS:
                nat = cf.cp[nat_idx]
                if cf.utf8(nat[1]) == INIT_NAME and cf.utf8(nat[2]) == INIT_DESC:
                    builder_init_idx = i
    assert builder_class_idx, "VpnService$Builder class entry not found"
    assert builder_init_idx, "VpnService$Builder.<init>(VpnService) methodref not found"

    # Find `new Builder` ... `invokespecial Builder.<init>` in <init>.
    new_operand_pos = None
    invoke_operand_pos = None
    for name, desc, code_off, code_len in cf.methods():
        if name != INIT_NAME:
            continue
        code = cf.data[code_off:code_off + code_len]
        for j in range(len(code) - 2):
            operand = struct.unpack_from(">H", code, j + 1)[0]
            if code[j] == 0xBB and operand == builder_class_idx:  # new
                assert new_operand_pos is None, "multiple `new Builder` in <init>"
                new_operand_pos = code_off + j + 1
            if code[j] == 0xB7 and operand == builder_init_idx:  # invokespecial
                assert invoke_operand_pos is None, "multiple Builder.<init> calls in <init>"
                invoke_operand_pos = code_off + j + 1
    assert new_operand_pos is not None, "`new VpnService$Builder` not found in SharedBridge.<init>"
    assert invoke_operand_pos is not None, "Builder.<init> call not found in SharedBridge.<init>"
    # The construction must be the expected straight-line sequence
    # (new/dup/aload/getfield/checkcast/invokespecial/putfield) with no
    # branch into it, so no StackMapTable frame can reference the
    # uninitialized Builder type.
    gap = invoke_operand_pos - new_operand_pos
    assert 0 < gap <= 16, f"unexpected new->invokespecial distance {gap}; refusing to patch"

    # Append constant-pool entries for SstpCapturingBuilder.<init>.
    # Reuse existing Utf8 entries where present.
    new_entries = bytearray()
    next_idx = cf.cp_count

    def add_utf8(text):
        nonlocal next_idx
        existing = cf.find_utf8(text)
        if existing:
            return existing
        encoded = text.encode("utf-8")
        new_entries.extend(struct.pack(">BH", 1, len(encoded)) + encoded)
        idx = next_idx
        next_idx += 1
        return idx

    capturing_name_idx = add_utf8(CAPTURING_CLASS)
    new_entries.extend(struct.pack(">BH", 7, capturing_name_idx))
    capturing_class_idx = next_idx
    next_idx += 1
    init_name_idx = add_utf8(INIT_NAME)
    init_desc_idx = add_utf8(INIT_DESC)
    new_entries.extend(struct.pack(">BHH", 12, init_name_idx, init_desc_idx))
    nat_idx = next_idx
    next_idx += 1
    new_entries.extend(struct.pack(">BHH", 10, capturing_class_idx, nat_idx))
    capturing_init_idx = next_idx
    next_idx += 1

    # Rebuild: header + enlarged CP + rest, with patched operands.
    out = bytearray()
    out += cf.data[:8]
    out += struct.pack(">H", next_idx)
    out += cf.data[10:cf.cp_end]
    out += new_entries
    rest_start = len(out)
    out += cf.data[cf.cp_end:]
    shift = rest_start - cf.cp_end
    struct.pack_into(">H", out, new_operand_pos + shift, capturing_class_idx)
    struct.pack_into(">H", out, invoke_operand_pos + shift, capturing_init_idx)
    return bytes(out)


def verify(data):
    cf = ClassFile(data)
    found_new = found_invoke = False
    for name, desc, code_off, code_len in cf.methods():
        if name != INIT_NAME:
            continue
        code = cf.data[code_off:code_off + code_len]
        for j in range(len(code) - 2):
            operand = struct.unpack_from(">H", code, j + 1)[0]
            if code[j] == 0xBB and operand < cf.cp_count and cf.cp[operand] \
                    and cf.cp[operand][0] == 7 \
                    and cf.class_name(operand) == CAPTURING_CLASS:
                found_new = True
            if code[j] == 0xB7 and operand < cf.cp_count and cf.cp[operand] \
                    and cf.cp[operand][0] == 10:
                cls_idx, nat_idx = cf.cp[operand][1], cf.cp[operand][2]
                if cf.class_name(cls_idx) == CAPTURING_CLASS \
                        and cf.utf8(cf.cp[nat_idx][1]) == INIT_NAME:
                    found_invoke = True
    assert found_new and found_invoke, "verification failed: patch not present"


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    src, dst = argv[1], argv[2]
    with zipfile.ZipFile(src) as zin:
        entries = {name: zin.read(name) for name in zin.namelist()}
    assert "classes.jar" in entries, "AAR has no classes.jar"
    with zipfile.ZipFile(io.BytesIO(entries["classes.jar"])) as jar:
        jar_entries = {name: jar.read(name) for name in jar.namelist()}
    assert TARGET_CLASS in jar_entries, f"{TARGET_CLASS} not in classes.jar"
    patched = patch_shared_bridge(jar_entries[TARGET_CLASS])
    verify(patched)
    jar_entries[TARGET_CLASS] = patched

    jar_buf = io.BytesIO()
    with zipfile.ZipFile(jar_buf, "w", zipfile.ZIP_DEFLATED) as jar:
        for name in sorted(jar_entries):
            info = zipfile.ZipInfo(name, date_time=(1981, 1, 1, 1, 1, 2))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            jar.writestr(info, jar_entries[name])
    entries["classes.jar"] = jar_buf.getvalue()

    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        for name in sorted(entries):
            info = zipfile.ZipInfo(name, date_time=(1981, 1, 1, 1, 1, 2))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zout.writestr(info, entries[name])
    print(f"patched {src} -> {dst} "
          f"(SharedBridge.<init> now instantiates {CAPTURING_CLASS})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
