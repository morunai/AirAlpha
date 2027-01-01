"""Opt-in build of lwIP with this port for AArch64 glibc. See README.md.

Takes existing files only and runs nothing but clang and lld: no upstream script or
makefile, and not the result. With --modules it then also compiles the modules that use
lwIP, for link_reference.py --lwip-objects.
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent))
from link_reference import (LOADER, LWIP_MODULES, RUNTIME, VERSION_SCRIPT, Elf,  # noqa: E402
                            defined, glibc, inspect)

COMMIT = "af676ca4fc19cdd4f2950a0ec3c8c2828ee7ef75"
SRC_TREE = "fb1791a6aaa6d7854387ffeb337986b37e7a83a8"  # git tree of src/ in COMMIT
COPYING_BLOB = "90465f592ceafc10f2e8d3374cf52d55a39d6cde"
SOURCES = """core/def.c core/inet_chksum.c core/init.c core/ip.c core/mem.c core/memp.c core/netif.c
    core/pbuf.c core/tcp.c core/tcp_in.c core/tcp_out.c core/timeouts.c core/udp.c
    core/ipv6/ethip6.c core/ipv6/icmp6.c core/ipv6/inet6.c core/ipv6/ip6.c core/ipv6/ip6_addr.c
    core/ipv6/mld6.c core/ipv6/nd6.c netif/ethernet.c""".split()
# All that the objects may need from outside. Anything else, such as rand or printf, means
# that a default of lwIP came back.
IMPORTS = set("""abort clock_gettime memcmp memcpy memmove memset pthread_self strlen strncmp
    strtol OPENSSL_init_crypto RAND_bytes __stack_chk_fail __stack_chk_guard""".split())
EXPORTS = {"aa_lwip_init", "aa_lwip_random", "aa_lwip_check_owner", "aa_lwip_fail"}
NAME = "libairalpha-lwip-reference.so"
CFLAGS = """--target=aarch64-unknown-linux-gnu -march=armv8-a -std=c11 -fPIC -O2
    -fno-strict-aliasing -fstack-protector-strong -Wall -Wextra -Werror""".split()


def git_id(kind, data):
    return hashlib.sha1(b"%s %d\0" % (kind, len(data)) + data).hexdigest()


def git_tree(directory):
    rows = []
    for path in directory.iterdir():
        if path.is_symlink():
            raise ValueError(f"symbolic link in the lwIP source: {path}")
        if path.is_dir():
            rows.append((path.name + "/", b"40000", path.name, git_tree(path)))
        else:
            rows.append((path.name, b"100644", path.name, git_id(b"blob", path.read_bytes())))
    return git_id(b"tree", b"".join(
        mode + b" " + name.encode() + b"\0" + bytes.fromhex(sha)
        for _, mode, name, sha in sorted(rows, key=lambda row: row[0].encode())))


def sizes(elf):
    """Bytes of code and constants, initialised data, and zeroed data."""
    text = data = bss = 0
    for _, kind, flags, _, _, size, *_ in elf.sections:
        if flags & 2:
            if kind == 8:
                bss += size
            elif flags & 1:
                data += size
            else:
                text += size
    return text, data, bss


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for option, text in [
            ("lwip", "lwIP source directory, exactly at the pinned commit"),
            ("sysroot", "AArch64 glibc headers in usr/include"),
            ("openssl-include", "openssl/*.h of OpenSSL 3, configured for 64-bit Linux"),
            ("openssl-lib", "directory with libcrypto.a of the same release"),
            ("lld", "rust-lld executable, or another generic lld"),
            ("glibc-runtime", "directory with libc.so.6 and the other glibc shared libraries"),
            ("glibc-dev", "directory with crti.o, crtn.o and libc_nonshared.a"),
            ("gcc-lib", "directory with crtbeginS.o, crtendS.o and libgcc.a"),
            ("out", "output directory, must not exist yet")]:
        parser.add_argument("--" + option, type=Path, required=True, help=text)
    parser.add_argument("--max-glibc", type=glibc, required=True, metavar="2.N",
                        help="fail if the result needs a newer glibc symbol version")
    parser.add_argument("--modules", action="store_true", help="also compile the modules on lwIP")
    parser.add_argument("--cc", default="clang", help="clang, default %(default)s")
    args = parser.parse_args()

    def find(directory, name, pattern=None):
        path = directory / name
        if not path.is_file() and pattern:
            matches = sorted(directory.glob(pattern))
            path = matches[0] if len(matches) == 1 else path
        if not path.is_file():
            raise ValueError(f"missing input file: {path}")
        return path.absolute()

    lwip, sysroot, ssl = (p.absolute() for p in (args.lwip, args.sysroot, args.openssl_include))
    if git_tree(lwip / "src") != SRC_TREE or \
            git_id(b"blob", find(lwip, "COPYING").read_bytes()) != COPYING_BLOB:
        raise ValueError(f"{lwip} is not unmodified lwIP {COMMIT}")
    find(sysroot / "usr/include", "features.h")
    crypto = find(args.openssl_lib, "libcrypto.a")
    lld = find(args.lld.parent, args.lld.name)
    runtime = [find(args.glibc_runtime, *names) for names in RUNTIME]
    loader = find(args.glibc_runtime, *LOADER)
    crti, crtn, nonshared = (find(args.glibc_dev, n)
                             for n in ("crti.o", "crtn.o", "libc_nonshared.a"))
    begin, end, libgcc = (find(args.gcc_lib, n) for n in ("crtbeginS.o", "crtendS.o", "libgcc.a"))
    version = re.search(r'define OPENSSL_VERSION_TEXT "(OpenSSL 3\.[^"]+)"',
                        find(ssl, "openssl/opensslv.h").read_text())
    if not version or version[1].encode() not in crypto.read_bytes():
        raise ValueError("the OpenSSL headers and libcrypto.a are not the same OpenSSL 3 release")

    args.out.mkdir()
    out = args.out.absolute()
    # No CPATH, SDKROOT, CCC_OVERRIDE_OPTIONS or LLD_* variables.
    env = {"PATH": os.environ.get("PATH", ""), "TMPDIR": str(out), "LC_ALL": "C"}
    resource = subprocess.run([args.cc, "-print-resource-dir"], env=env, check=True,
                              capture_output=True, text=True).stdout.strip()
    roots = [f"{p}/" for p in (HERE, HERE.parent, lwip / "src", sysroot, ssl, resource)]
    flags = [*CFLAGS, f"--sysroot={sysroot}", "-I", HERE, "-I", lwip / "src/include",
             "-isystem", ssl, "-isystem", ssl / "aarch64-linux-gnu"]

    def build(source):
        # nd6.c has an unused parameter and variable when router solicitation is off.
        quiet = ["-Wno-unused-parameter", "-Wno-unused-variable"] * (source.name == "nd6.c")
        obj = out / (source.stem + ".o")
        subprocess.run([args.cc, *flags, *quiet, "-MD", "-MF", obj.with_suffix(".d"), "-c", source,
                        "-o", obj], env=env, check=True)
        headers = obj.with_suffix(".d").read_text().replace("\\\n", " ").split()[1:]
        outside = [h for h in headers if not h.startswith(tuple(roots))]
        if outside:
            raise ValueError(f"headers from outside the inputs: {outside}")
        return obj

    objects, total = [], [0, 0, 0]
    for source in [lwip / "src" / s for s in SOURCES] + [HERE / "port.c"]:
        obj = build(source)
        size = sizes(Elf(obj))
        total = [a + b for a, b in zip(total, size)]
        print(f"{obj.name:16} text {size[0]:6} data {size[1]:4} bss {size[2]:7}")
        objects.append(obj)
    print("lwIP and port: text {} data {} bss {}".format(*total))

    have = set().union(*(defined(Elf(o), 2) for o in objects))
    need = {s[0] for o in objects for s in Elf(o).symbols(2) if s[1] in (1, 2) and not s[3]} - have
    need.discard("_GLOBAL_OFFSET_TABLE_")
    print("imports:", *sorted(need))
    if need - IMPORTS:
        raise ValueError(f"unexpected imports: {sorted(need - IMPORTS)}")

    (out / "exports.ver").write_text(VERSION_SCRIPT)
    unchecked = out / (NAME + ".unchecked")
    subprocess.run(
        [lld, "-flavor", "gnu", "-m", "aarch64linux", "-shared", "--no-undefined",
         "-z", "text", "-z", "relro", "-z", "now", "-z", "noexecstack", "--eh-frame-hdr",
         "--hash-style=gnu", "--build-id=sha1", "--fatal-warnings", "-soname", NAME,
         "--version-script", out / "exports.ver", "-o", unchecked,
         crti, begin, *objects, crypto, libgcc, "--as-needed", *runtime,
         nonshared, loader, libgcc, end, crtn], check=True, env=env)
    problems = inspect(unchecked, EXPORTS, args.max_glibc)
    if problems:
        raise ValueError("\nerror: ".join(problems))
    unchecked.rename(out / NAME)
    print("linked with libcrypto: text {} data {} bss {}".format(*sizes(Elf(out / NAME))))
    print("sha256:", hashlib.sha256((out / NAME).read_bytes()).hexdigest())
    print("linked, not loaded or run:", out / NAME)
    if args.modules:
        for module in LWIP_MODULES:
            build(HERE.parent / f"{module}.c")
        print("compiled, not linked:", *LWIP_MODULES)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"error: {error}")
