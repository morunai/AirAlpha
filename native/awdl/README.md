# AWDL node with a C interface

Wraps the state machine of [owly-awdl](https://github.com/t4t5/owly) 0.5.0, commit
`b611c3024924cf9fa20a048dfeaaafd3ce1e39c2`, MIT. Its copyright notice and license text must
go with any binary. Its source is not in this repository. Cargo fetches it by commit, and it
has no further dependencies, build script or procedural macro. `awdl.h` has all rules for
callers, and `../awdl_netif.h` connects it to lwIP.

```sh
cargo build --locked --release --target aarch64-unknown-linux-gnu --target-dir /abs/out
python3 native/test_awdl_netif.py --lwip-root /abs/lwip --owly-root /abs/owly-clone
```

The first line needs that Rust target (`rustup target add`). The result links against glibc
2.24 and needs only symbols of 2.17, but has never run on AArch64. The library is
`no_std` and uses only `malloc`, `free`, `abort` and the `mem*` functions of libc.

## What a radio backend must provide

- **Raw frames both ways.** It sends complete 802.11 frames with our own addresses, sequence
  number and the BSSID `00:25:00:ff:94:73`: broadcast vendor action frames, and data frames
  with neither ToDS nor FromDS. It receives the same from others, including action frames
  from stations it is not associated with. An IBSS data interface alone cannot do this, as
  the action frames and the AWDL header need monitor and injection, or an equivalent.
- **ACKs.** Something must acknowledge unicast to `config.mac` within a SIFS, so in hardware:
  a station, an IBSS on that BSSID, or an active monitor, with this MAC address. Passive
  monitor plus injection is not enough, as the phone then repeats everything and gives up.
- **One channel.** The node never hops. The radio stays on 6, 44 or 149 all the time, or with
  `shared` in all the slots it announces.
- **Time.** Frames are timestamped on arrival, and sent between `at` and `until`. Action
  frames announce the schedule as of `at` in units of 1.024 ms, so each delay until they are
  on the air becomes an error of the peer's clock. Data keeps 3 ms clear of the slot edges,
  which delay and jitter together must not use up. No deep driver queue, no power save.
- **Aggregates.** Received A-MSDUs are longer than `AA_AWDL_FRAME_MAX`. Set `accept_addba`
  only if the radio reorders A-MPDUs and sends Block ACKs for this address.
- **Retries.** With `shared` 0 unicast is marked `no_ack`, so it is sent once. lwIP recovers
  badly from loss, see the output of the test with a loss rate: `plain transfer 20`.
