"""Sends a whole photo over two simulated AWDL nodes, on macOS with Homebrew openssl@3:

    python3 native/test_awdl_send.py --lwip-root LWIP --owly-root OWLY [--build plain|ubsan] [CASE ...]

Real lwip_send.c, lwIP, TLS and AWDL framing from the camera to a scripted receiver in another
process. Options, builds and limits are those of test_awdl_netif.py: no radio, network or
device. CASE is WHAT:exclusive|retry|shared:LOSS-PERMILLE:SLOTS[:SEED], with SLOTS of 16 in which the phone
is there. Prints the virtual time of /Upload, which every case compares with the photo. Keeps
its output, with some of the received requests, in a new airalpha-awdl-send.* directory in the
project root.
"""
from test_awdl_netif import MODULES, main
from test_lwip_connect import FORBIDDEN, SSL
from test_lwip_send import MODULES as SEND, arguments, check_requests

CASES = [f"photo:{mode}:{loss}:{slots}" for slots in (8, 15) for mode in ("exclusive", "retry", "shared")
         for loss in (0, 10, 20, 30, 50, 100)]
CASES += [f"{what}:{mode}:20:{slots}" for what in ("decline", "peerlost", "linklost")
          for mode, slots in (("exclusive", 15), ("shared", 8))]
check = check_requests()


def verify(directory, case):
    names = sorted(p.name for p in directory.iterdir())
    what, _, *rest = case.split(":")
    saved = what == "photo" and rest[:2] == ["20", "15"]
    assert names == (["ask", "discover", "upload"] if saved else []), names
    if names:
        assert (directory / "discover").read_bytes().startswith(b"POST /Discover ")
        check((directory / "ask").read_bytes(), (directory / "upload").read_bytes())


if __name__ == "__main__":
    main(__doc__, "awdl_send", sorted({*MODULES, *SEND}), CASES,
         FORBIDDEN - {"_socketpair"} | {"_clock_gettime"}, SSL, arguments, verify)
