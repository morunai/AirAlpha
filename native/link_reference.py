"""Opt-in reference link of the AArch64 TLS objects. See BUILD.md.

Links existing files into one generic Linux shared library and inspects it.
Nothing is compiled, loaded or run, and there is no camera entry point.
"""
import argparse
import hashlib
import re
import struct
import subprocess
import sys
from pathlib import Path

MODULES = """tls_session tls_writer tls_photo tls_reply tls_offer tls_discover tls_client send_photo
    verified_source endpoint_connect endpoint_tls endpoint_send photo_file send_wait mdns_rx upload
    playback discovery endpoint link_search mdns_input snapshot negotiation transfer photo_transfer
    upload_http upload_reply ble_wake""".split()
# These need lwIP. lwip_port/build.py --modules compiles them together with it.
LWIP_MODULES = "lwip_mdns lwip_stream lwip_connect lwip_send awdl_netif awdl_ibss lwip_discover".split()
# SONAME, and the name of the real file in glibc releases before 2.34.
RUNTIME = [("libpthread.so.0", "libpthread-2.*.so"), ("libdl.so.2", "libdl-2.*.so"),
           ("libm.so.6", "libm-2.*.so"), ("libc.so.6", "libc-2.*.so")]
LOADER = ("ld-linux-aarch64.so.1", "ld-2.*.so")
NAME = "libairalpha-reference.so"
# Without this, every OpenSSL symbol is exported and can bind to, or replace,
# those of another OpenSSL in the same process.
VERSION_SCRIPT = "{ global: aa_*; local: *; };\n"


class Elf:
    def __init__(self, path):
        self.data = d = path.read_bytes()
        if d[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", d, 18)[0] != 183:
            raise ValueError(f"not AArch64 little-endian ELF: {path}")
        self.type = struct.unpack_from("<H", d, 16)[0]
        phoff, shoff = struct.unpack_from("<QQ", d, 32)
        phnum, _, shnum = struct.unpack_from("<HHH", d, 56)
        # type, flags, offset, vaddr, paddr, filesz, memsz, align
        self.segments = [struct.unpack_from("<IIQQQQQQ", d, phoff + i * 56) for i in range(phnum)]
        # name, type, flags, addr, offset, size, link, info, align, entsize
        self.sections = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * 64) for i in range(shnum)]

    def section(self, kind):
        return next((s for s in self.sections if s[1] == kind), None)

    def text(self, section, offset):
        start = self.sections[section[6]][4] + offset
        return self.data[start:self.data.index(b"\0", start)].decode()

    def symbols(self, kind):
        """(name, binding, visibility, section index, version index) of each symbol."""
        table, versions = self.section(kind), self.section(0x6fffffff)
        for i in range(1, table[5] // 24):
            name, info, other, index = struct.unpack_from("<IBBH", self.data, table[4] + i * 24)
            version = struct.unpack_from("<H", self.data, versions[4] + i * 2)[0] if versions else 0
            yield self.text(table, name), info >> 4, other & 3, index, version & 0x7fff

    def dynamic(self):
        table, tags = self.section(6), {}
        for tag, value in struct.iter_unpack("<qQ", self.data[table[4]:table[4] + table[5]]):
            if tag == 0:
                break
            tags.setdefault(tag, []).append(value)
        return table, tags

    def needed_versions(self):
        table, found = self.section(0x6ffffffe), set()
        offset = table[4] if table else 0
        while offset:
            _, count, _, aux, step = struct.unpack_from("<HHIII", self.data, offset)
            aux += offset
            for _ in range(count):
                _, _, _, name, following = struct.unpack_from("<IHHII", self.data, aux)
                found.add(self.text(table, name))
                aux += following
            offset = offset + step if step else 0
        return found


def glibc(text):
    """GLIBC_2.17 or 2.17 as a comparable tuple."""
    return tuple(int(n) for n in text.removeprefix("GLIBC_").split("."))


def defined(elf, kind):
    """Global or weak symbols that the file defines and other files can see."""
    return {name for name, binding, visibility, index, _ in elf.symbols(kind)
            if index and binding in (1, 2) and visibility in (0, 3)}


def inspect(path, expected, ceiling):
    elf = Elf(path)
    table, tags = elf.dynamic()
    needed = [elf.text(table, v) for v in tags.get(1, [])]
    versions = elf.needed_versions()
    exports = defined(elf, 11)
    unversioned = [s[0] for s in elf.symbols(11) if not s[3] and s[1] != 2 and s[4] < 2]
    stack = [s for s in elf.segments if s[0] == 0x6474e551]
    other = [v for v in versions if not v.startswith("GLIBC_2.")]
    newest = max((glibc(v) for v in versions if v not in other), default=(0,))
    now = 24 in tags or tags.get(30, [0])[0] & 8 or tags.get(0x6ffffffb, [0])[0] & 1
    problems = [message for bad, message in [
        (elf.type != 3, "not a shared object"),
        (exports != expected, f"unexpected exports: {sorted(exports ^ expected)}"),
        (set(needed) - {s for s, _ in RUNTIME + [LOADER]}, f"unexpected dependencies: {needed}"),
        (other, f"unexpected symbol versions: {other}"),
        (newest > ceiling, "needs a newer glibc than --max-glibc"),
        (unversioned, f"unversioned imports: {unversioned}"),
        (22 in tags or tags.get(30, [0])[0] & 4, "has text relocations"),
        (15 in tags or 29 in tags, "has an RPATH or RUNPATH"),
        (not now, "not BIND_NOW"),
        (not any(s[0] == 0x6474e552 for s in elf.segments), "no RELRO segment"),
        (len(stack) != 1 or stack[0][1] & 1, "stack is not marked non-executable"),
        (any(s[0] == 1 and s[1] & 3 == 3 for s in elf.segments), "writable, executable segment"),
    ] if bad]
    print(f"exports: {len(exports)} symbols, all aa_*: {all(s.startswith('aa_') for s in exports)}")
    print("needs:", *needed)
    print("newest glibc symbol version:", ".".join(map(str, newest)))
    print("weak unversioned imports:", *sorted(
        s[0] for s in elf.symbols(11) if not s[3] and s[1] == 2 and s[4] < 2))
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for option, text in [
            ("lld", "rust-lld executable, or another generic lld"),
            ("objects", "directory with the 28 objects from make tls-aarch64"),
            ("openssl-lib", "directory with libssl.a and libcrypto.a"),
            ("glibc-runtime", "directory with libc.so.6 and the other glibc shared libraries"),
            ("glibc-dev", "directory with crti.o, crtn.o and libc_nonshared.a"),
            ("gcc-lib", "directory with crtbeginS.o, crtendS.o and libgcc.a"),
            ("out", "output directory, must not exist yet")]:
        parser.add_argument("--" + option, type=Path, required=True, help=text)
    parser.add_argument("--max-glibc", type=glibc, required=True, metavar="2.N",
                        help="fail if the result needs a newer glibc symbol version")
    parser.add_argument("--lwip-objects", type=Path,
                        help="optional --out of lwip_port/build.py --modules, to link lwIP too")
    parser.add_argument("--awdl-lib", type=Path,
                        help="libairalpha_awdl.a, see awdl/README.md. Goes with --lwip-objects")
    args = parser.parse_args()
    if bool(args.lwip_objects) != bool(args.awdl_lib):
        parser.error("--lwip-objects and --awdl-lib go together")
    missing = []

    def find(directory, name, pattern=None):
        path = directory / name
        if not path.is_file() and pattern:
            matches = sorted(directory.glob(pattern))
            path = matches[0] if len(matches) == 1 else path
        if not path.is_file():
            missing.append(str(path))
        return path.absolute()

    lld = find(args.lld.parent, args.lld.name)
    objects = [find(args.objects, m + ".o") for m in MODULES]
    if args.lwip_objects:
        # build.py starts with an empty directory, so every other object there is of lwIP.
        objects += [find(args.lwip_objects, m + ".o") for m in ["port", *LWIP_MODULES]]
        objects += sorted({o.absolute() for o in args.lwip_objects.glob("*.o")} - set(objects))
        awdl = find(args.awdl_lib.parent, args.awdl_lib.name)
    openssl = [find(args.openssl_lib, n) for n in ("libssl.a", "libcrypto.a")]
    runtime = [find(args.glibc_runtime, *names) for names in RUNTIME]
    loader = find(args.glibc_runtime, *LOADER)
    crti, crtn, nonshared = (find(args.glibc_dev, n)
                             for n in ("crti.o", "crtn.o", "libc_nonshared.a"))
    begin, end, libgcc = (find(args.gcc_lib, n) for n in ("crtbeginS.o", "crtendS.o", "libgcc.a"))
    if missing:
        sys.exit("error: missing input files:\n  " + "\n  ".join(missing))
    # A module that only the Makefile knows must not be left out silently.
    extra = {p.stem for p in args.objects.glob("*.o")} - set(MODULES)
    if extra:
        sys.exit(f"error: objects not in MODULES: {sorted(extra)}")
    # Only some older releases have this one. --no-undefined reports it if needed.
    pthread = [p.absolute() for p in [args.glibc_dev / "libpthread_nonshared.a"] if p.is_file()]
    expected = set().union(*(defined(Elf(o), 2) for o in objects))
    expected = {s for s in expected if s.startswith("aa_")}
    libraries = []
    if args.lwip_objects:
        header = (Path(__file__).absolute().parent / "awdl/awdl.h").read_text()
        header = re.sub("//.*", "", header)
        functions = sorted(set(re.findall(r"\b(aa_awdl_\w+)\(", header)))
        expected |= set(functions)
        libraries = [awdl, *(x for f in functions for x in ("-u", f))]

    args.out.mkdir()
    out = args.out.absolute()
    (out / "exports.ver").write_text(VERSION_SCRIPT)
    unchecked = out / (NAME + ".unchecked")
    subprocess.run(
        [lld, "-flavor", "gnu", "-m", "aarch64linux", "-shared", "--no-undefined",
         "-z", "text", "-z", "relro", "-z", "now", "-z", "noexecstack", "--eh-frame-hdr",
         "--hash-style=gnu", "--build-id=sha1", "--fatal-warnings", "-soname", NAME,
         "--version-script", out / "exports.ver", "-o", unchecked,
         crti, begin, *objects, *libraries, *openssl, libgcc, "--as-needed", *runtime, *pthread,
         nonshared, loader, libgcc, end, crtn],
        check=True, env={"LC_ALL": "C"})  # LLD_* variables must not change the link
    problems = inspect(unchecked, expected, args.max_glibc)
    if problems:
        sys.exit("error: " + "\nerror: ".join(problems))
    unchecked.rename(out / NAME)
    print("sha256:", hashlib.sha256((out / NAME).read_bytes()).hexdigest())
    print("linked, not loaded or run:", out / NAME)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"error: {error}")
