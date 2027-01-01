"""Tests lwip_discover.c on the simulated AWDL link of test_awdl_netif.c, on macOS with
Homebrew openssl@3:

    python3 native/test_lwip_discover.py --lwip-root LWIP --owly-root OWLY [--build plain|ubsan] [CASE ...]

LWIP and OWLY are as for test_awdl_netif.py, and so is the offline Cargo build. Real lwIP,
TLS and Owly nodes, but no network, radio or device I/O: two processes exchange frames over one
anonymous socketpair, on a virtual clock. Keeps its output in a new airalpha-lwip-discover.*
directory in the project root. NOT the AArch64 Linux build.
"""
import argparse
import os
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from test_lwip_connect import BUILDS, FORBIDDEN, LWIP_SOURCES, SSL, directory, guard

HERE = Path(__file__).resolve().parent
MODULES = """lwip_discover lwip_send lwip_connect lwip_stream lwip_mdns awdl_netif mdns_input
    endpoint link_search discovery tls_client tls_session send_photo tls_discover tls_offer
    tls_photo tls_reply tls_writer photo_transfer transfer upload_http upload_reply negotiation
    snapshot playback upload""".split()

parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--lwip-root", type=directory, required=True)
parser.add_argument("--owly-root", type=Path, required=True)
parser.add_argument("--build", choices=BUILDS, help="only this build")
parser.add_argument("case", nargs="*", help="only these cases")
options = parser.parse_args()
LWIP, OWLY = options.lwip_root / "src", options.owly_root.resolve()
if not (OWLY / ".git").exists():
    parser.error("--owly-root is not a git clone")

TMP = Path(tempfile.mkdtemp(prefix="airalpha-lwip-discover.", dir=HERE.parent))
ENV = {**os.environ, "TMPDIR": str(TMP), "MallocScribble": "1", "MallocPreScribble": "1",
       # As in test_awdl_netif.py: Cargo writes only here and fetches only from the local clone.
       "CARGO_HOME": str(TMP / "cargo"), "CARGO_NET_GIT_FETCH_WITH_CLI": "true",
       "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{OWLY.as_uri()}.insteadOf",
       "GIT_CONFIG_VALUE_0": "https://github.com/t4t5/owly", "GIT_ALLOW_PROTOCOL": "file"}
for name in ("CPATH", "C_INCLUDE_PATH", "LIBRARY_PATH", "SDKROOT", "RUSTFLAGS",
             "CARGO_BUILD_TARGET", "CARGO_ENCODED_RUSTFLAGS"):
    ENV.pop(name, None)
print("build directory:", TMP, flush=True)


def run(*args, cwd=TMP, env={}, **more):
    return subprocess.run(args, check=True, timeout=300, env={**ENV, **env}, cwd=cwd, **more)


header = (HERE / "lwip_port/arch/cc.h").read_text()
assert header.count(guard) == 1, "the platform check in arch/cc.h has changed"
(TMP / "host/arch").mkdir(parents=True)
(TMP / "host/arch/cc.h").write_text(header.replace(guard, ""))


def rust(kind):
    checks = "true" if kind == "ubsan" else "false" # UBSan does not cover Rust
    run("cargo", "build", "--quiet", "--locked", "--release", "--manifest-path",
        HERE / "awdl/Cargo.toml", "--target-dir", TMP / f"rust-{kind}",
        env={"CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS": checks,
             "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS": checks})


def build(kind):
    extra, objects, exe = BUILDS[kind], TMP / kind, TMP / f"{kind}-test"
    objects.mkdir()
    flags = ["clang", "-std=c11", "-Wall", *extra, "-I", TMP / "host", "-I", HERE / "lwip_port",
             "-I", HERE, "-isystem", LWIP / "include", "-c"]
    run(*flags, "-Wno-unused-variable", *(LWIP / source for source in LWIP_SOURCES), cwd=objects)
    run(*flags, "-Wextra", "-Werror", "-I", SSL / "include",
        *(HERE / f"{module}.c" for module in ["test_lwip_discover", *MODULES]), cwd=objects)
    rust(kind)
    run("clang", *extra, *sorted(objects.glob("*.o")), TMP / f"rust-{kind}/release/libairalpha_awdl.a",
        SSL / "lib/libssl.dylib", SSL / "lib/libcrypto.dylib", "-Wl,-dead_strip", "-o", exe)
    out = run("nm", "-u", exe, capture_output=True, text=True).stdout
    found = {line.split()[-1].split("$")[0] for line in out.splitlines() if line.strip()}
    assert {"_fork", "_socketpair"} <= found, found
    assert not found & (FORBIDDEN | {"_clock_gettime"}) - {"_socketpair"}, found
    known = run(exe, capture_output=True, text=True).stdout.split()
    assert known and set(options.case) <= set(known), known
    return [(kind, exe, case) for case in options.case or known]


def play(job):
    kind, exe, case = job
    try:
        done = subprocess.run([exe, case], timeout=150, env=ENV, cwd=TMP, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        code, text = done.returncode, done.stdout
    except subprocess.TimeoutExpired:
        code, text = "timeout", ""
    print(f"{kind} {case}: {'ok' if code == 0 else f'FAILED ({code})'}", text.strip(), flush=True)
    return None if code == 0 else f"{kind} {case}"


with ThreadPoolExecutor(os.cpu_count()) as pool:
    jobs = sum(pool.map(build, [k for k in BUILDS if options.build in (None, k)]), [])
    failed = [f for f in pool.map(play, jobs) if f]
if failed:
    raise SystemExit("FAILED: " + ", ".join(failed))
print("PASS")
