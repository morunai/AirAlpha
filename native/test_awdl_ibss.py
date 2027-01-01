"""Tests awdl_ibss.c, the forms in which a Wi-Fi driver takes and gives AWDL frames, on macOS:

    python3 native/test_awdl_ibss.py --lwip-root LWIP --owly-root OWLY [--build plain|ubsan] [CASE ...]

Exact bytes, damaged input, the recordings of real iPhones in OWLY/tests/captures, and the two
nodes of test_awdl_netif.py with every frame going through the codec. The driver and firmware
are a model. Options, builds and limits are those of test_awdl_netif.py: no radio, network or
device. Keeps its output in a new airalpha-awdl-ibss.* directory in the project root.
"""
import struct
import sys
from pathlib import Path

from test_awdl_netif import ALLOWED, MODULES, main


def frames(path):
    """The 802.11 frames in a pcap file with radiotap headers."""
    data = path.read_bytes()
    magic, link = struct.unpack_from("<I16xI", data)
    assert magic == 0xa1b2c3d4 and link == 127, path
    at = 24
    while at < len(data):
        size, full = struct.unpack_from("<II", data, at + 8)
        frame = data[at + 16:at + 16 + size]
        assert size == full == len(frame), path
        yield frame[struct.unpack_from("<H", frame, 2)[0]:]
        at += 16 + size


def arguments(tmp):
    owly = Path(sys.argv[sys.argv.index("--owly-root") + 1]).resolve()
    captures = sorted((owly / "tests/captures").glob("*.pcap"))
    assert captures, "no recordings in --owly-root"
    (tmp / "frames").write_bytes(b"".join(
        struct.pack("<H", len(f)) + f for c in captures for f in frames(c)))
    return [tmp / "frames"]


if __name__ == "__main__":
    ALLOWED.add("_open")
    main(__doc__, "awdl_ibss", ["awdl_ibss", *MODULES],
         ["codec", "captures", "transfer", "shared", "retry", "linkloss"], arguments=arguments)
