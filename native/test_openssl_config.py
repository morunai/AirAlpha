"""Run with python3 native/test_openssl_config.py on macOS with Homebrew openssl@3.

The library must not apply the host's openssl.cnf, which could load modules, also when
hashing a photo is its first use of OpenSSL. No network or device I/O.
"""
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
MAIN = r"""
#include "verified_source.c"
#include <openssl/provider.h>
#include <stdio.h>
int main(int argc, char **argv) {
    uint8_t out[32];
    (void)argv;
    if (argc > 1 ? EVP_Digest("a", 1, out, NULL, EVP_sha256(), NULL) != 1
                 : !digest((const uint8_t *)"a", 1, out)) return 1;
    printf("%d", OSSL_PROVIDER_available(NULL, "legacy"));
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    source, exe, config = (Path(tmp, n) for n in ("main.c", "main", "openssl.cnf"))
    source.write_text(MAIN)
    config.write_text("openssl_conf = a\n[a]\nproviders = b\n[b]\ndefault = c\nlegacy = c\n[c]\nactivate = 1\n")
    subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", HERE, "-I", SSL / "include",
                    source, HERE / "snapshot.c", HERE / "playback.c", HERE / "upload.c",
                    SSL / "lib/libcrypto.dylib", "-o", exe], check=True, timeout=60)
    env = {**os.environ, "OPENSSL_CONF": str(config)}
    def loaded(*args):
        return subprocess.run([exe, *args], env=env, check=True, capture_output=True, timeout=20).stdout
    assert loaded("plain") == b"1"  # the file would work
    assert loaded() == b"0"
print("PASS")
