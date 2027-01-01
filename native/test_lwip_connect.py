"""Tests lwip_connect.c over real lwIP TCP, on macOS with Homebrew openssl@3:

    python3 native/test_lwip_connect.py --lwip-root LWIP [--build plain|ubsan] [CASE ...]

Like test_lwip_stream.py, whose options, sources and harness it uses: memory only, no
network or device I/O, two processes that exchange frames over anonymous pipes. Keeps its
output in a new airalpha-lwip-connect-test.* directory in the project root.

test_lwip_send.py imports main from here.
"""
import argparse
import ast
import os
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")


def borrow(file, *names):
    """Constants from another test, without running that test."""
    tree = ast.parse((HERE / file).read_text())
    tree.body = [n for n in tree.body
                 if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) in names]
    scope = {}
    exec(compile(tree, file, "exec"), scope)
    return [scope[name] for name in names]


LWIP_SOURCES, BUILDS, FORBIDDEN, guard = borrow(
    "test_lwip_stream.py", "LWIP_SOURCES", "BUILDS", "FORBIDDEN", "guard")


def directory(value):
    if not (Path(value) / "src/include/lwip").is_dir():
        raise argparse.ArgumentTypeError("does not contain src/include/lwip")
    return Path(value).resolve()


def main(doc, name, modules, allowed=(), arguments=lambda tmp: [], verify=lambda *_: None):
    """Builds native/test_NAME.c with modules, and runs each of its cases in its own process.

    Both builds and their cases run in parallel. allowed: calls that are not forbidden here.
    arguments(tmp) gives further arguments for a case, verify(directory, case) checks files.
    """
    parser = argparse.ArgumentParser(description=doc, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lwip-root", type=directory, required=True, help="lwIP source root")
    parser.add_argument("--build", choices=BUILDS, help="only this build")
    parser.add_argument("case", nargs="*", help="only these cases")
    options = parser.parse_args()
    lwip = options.lwip_root / "src"

    tmp = Path(tempfile.mkdtemp(prefix=f"airalpha-{name.replace('_', '-')}-test.", dir=HERE.parent))
    env = {**os.environ, "TMPDIR": str(tmp), "MallocScribble": "1", "MallocPreScribble": "1"}
    for variable in ("CPATH", "C_INCLUDE_PATH"):
        env.pop(variable, None)
    print("build directory:", tmp, flush=True)

    def run(*args, timeout=120, cwd=tmp, **more):
        return subprocess.run(args, check=True, timeout=timeout, env=env, cwd=cwd, **more)

    port = (HERE / "lwip_port/arch/cc.h").read_text()
    assert port.count(guard) == 1, "the platform check in arch/cc.h has changed"
    (tmp / "host/arch").mkdir(parents=True)
    (tmp / "host/arch/cc.h").write_text(port.replace(guard, ""))
    more = arguments(tmp)

    def build(kind):
        extra, objects, exe = BUILDS[kind], tmp / kind, tmp / f"{kind}-test"
        objects.mkdir()
        flags = ["clang", "-std=c11", "-Wall", *extra, "-I", tmp / "host", "-I",
                 HERE / "lwip_port", "-I", HERE, "-isystem", lwip / "include", "-c"]
        # nd6.c has an unused variable when router solicitation is off.
        run(*flags, "-Wno-unused-variable", *(lwip / source for source in LWIP_SOURCES), cwd=objects)
        run(*flags, "-Wextra", "-Werror", "-I", SSL / "include", HERE / "lwip_port/port.c",
            *(HERE / f"{module}.c" for module in [f"test_{name}", *modules]), cwd=objects)
        run("clang", *extra, *sorted(objects.glob("*.o")), SSL / "lib/libssl.dylib",
            SSL / "lib/libcrypto.dylib", "-o", exe)
        out = run("nm", "-u", exe, capture_output=True, text=True).stdout
        found = {line.split()[-1].split("$")[0] for line in out.splitlines() if line.strip()}
        assert {"_fork", "_SSL_do_handshake"} <= found, found
        assert not found & FORBIDDEN - set(allowed), found & FORBIDDEN
        assert "_clock_gettime" not in found, "the virtual clock is not used"
        known = run(exe, capture_output=True, text=True).stdout.split()
        assert known and set(options.case) <= set(known), known
        return [(kind, exe, case) for case in options.case or known]

    def play(job):
        kind, exe, case = job
        cwd = tmp / f"{kind}-{case}"
        cwd.mkdir()
        try:
            done = subprocess.run([exe, case, *more], timeout=150, env=env, cwd=cwd, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            code, text = done.returncode, done.stdout
            if not code:
                verify(cwd, case)
        except subprocess.TimeoutExpired:
            code, text = "timeout", ""
        except (AssertionError, OSError, ValueError) as error:
            code, text = f"wrong files: {error!r:.200}", ""
        print(f"{kind} {case}: {'ok' if code == 0 else f'FAILED ({code})'}", text.strip(), flush=True)
        return None if code == 0 else f"{kind} {case}"

    with ThreadPoolExecutor(os.cpu_count()) as pool:
        jobs = sum(pool.map(build, [k for k in BUILDS if options.build in (None, k)]), [])
        failed = [f for f in pool.map(play, jobs) if f]
    if failed:
        raise SystemExit("FAILED: " + ", ".join(failed))
    print("PASS")


if __name__ == "__main__":
    main(__doc__, "lwip_connect", ["lwip_connect", "lwip_stream", "endpoint", "link_search",
                                   "discovery", "tls_client", "tls_session"])
