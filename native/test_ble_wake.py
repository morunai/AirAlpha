"""Run with python3 native/test_ble_wake.py. Host only, no Bluetooth or device I/O."""
import ctypes as c
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def test(lib):
    lib.aa_ble_wake_start.restype = lib.aa_ble_wake_stop.restype = c.c_size_t

    def start(step, address, tag=None):
        out = (c.c_uint8 * 36)(*[0xee] * 36)
        n = lib.aa_ble_wake_start(step, address, tag, out)
        assert all(b == 0xee for b in out[n:])
        return bytes(out[:n])

    off, address, parameters, data, on, end = (start(i, bytes(range(0xf1, 0xf7))) for i in range(6))
    assert off.hex() == "010a200100" and on.hex() == "010a200101" and end == b""
    assert address.hex() == "01052006" + "f1f2f3f4f5" + "76"  # top bits 01
    assert parameters.hex() == "0106200f" + "20003000" + "0001" + "00" * 7 + "07" + "00"
    # Every length in the advertisement agrees with its content.
    assert data[:4].hex() == "01082020" and len(data) == 36
    body, rest = data[5:5 + data[4]], data[5 + data[4]:]
    assert not any(rest)
    fields = []
    while body:
        fields.append((body[1], body[2:1 + body[0]]))
        body = body[1 + body[0]:]
    (flags, _), (kind, apple) = fields
    assert (flags, kind) == (1, 0xff) and apple[:3].hex() == "4c0005"
    assert apple[3] == len(apple) - 4 == 18
    assert apple[4:] == bytes(8) + b"\1" + bytes(9)  # no identity in it
    assert not start(0, None)

    # Version 3 differs only in the interval, the version and what is before it. The bytes are
    # those of anonymous_advert_bytes in owly's proto/ble.rs.
    tag = bytes.fromhex("123456")
    three = [start(i, bytes(range(0xf1, 0xf7)), tag) for i in range(6)]
    assert three[:2] + three[4:] == [off, address, on, end]
    assert three[2].hex() == "0106200f" + "a000a000" + "0001" + "00" * 7 + "07" + "00"
    wanted = "0512" + "40" + "123456" + "00" * 4 + "03" + "00" * 8 + "00"
    assert three[3].hex() == "01082020" + "1b" + "02011a" + "17ff4c00" + wanted + "00" * 4
    assert start(3, bytes(6), bytes(3))[17:19].hex() == "0000"

    done = lib.aa_ble_wake_done
    ok, no = bytes.fromhex("040e0401052000"), bytes.fromhex("040e040105200c")
    other, busy = bytes.fromhex("040e04010a2000"), bytes.fromhex("040f040c010520")
    for data, want in ((ok, 1), (no, -1), (busy, -1), (b"", 0), (other, 0), (other + ok, 1),
                       (other + no, -1), (b"\2" + ok, -1), (b"\4\x0e\0" + ok, 1)):
        assert done(address, data, len(data)) == want, data
    for n in range(len(ok)):
        assert done(address, ok[:n], n) == 0 and done(address, other + ok[:n], 7 + n) == 0
    assert done(None, ok, 7) == -1 and done(address, None, 1) == -1


with tempfile.TemporaryDirectory() as tmp:
    for name, extra in (("plain", []), ("ubsan", ["-fsanitize=undefined", "-fsanitize-trap=undefined"])):
        out = Path(tmp, name + ".dylib")
        subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", *extra, "-dynamiclib",
                        HERE / "ble_wake.c", "-o", out], check=True, timeout=60)
        test(c.CDLL(str(out)))
        print(name, "ok")
print("PASS")
