# AWDL node with a C interface

Wraps the state machine of [owly-awdl](https://github.com/t4t5/owly) 0.5.0, commit
`b611c3024924cf9fa20a048dfeaaafd3ce1e39c2`, MIT. Its copyright notice and license text must
go with any binary. Its source is not in this repository. Cargo fetches it by commit, and it
has no further dependencies, build script or procedural macro. `awdl.h` has all rules for
callers, and `../awdl_netif.h` connects it to lwIP.

```sh
cargo build --locked --release --target aarch64-unknown-linux-gnu --target-dir /abs/out
python3 native/test_awdl_netif.py --lwip-root /abs/lwip --owly-root /abs/owly-clone
python3 native/test_awdl_send.py --lwip-root /abs/lwip --owly-root /abs/owly-clone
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
- **Retries.** With `shared` 0 each unicast frame is sent once. Set it to 2 if the radio
  waits for the phone's ACK and repeats the frame a few times by itself. It must then stop
  at `until`, as a frame repeated after the phone has left holds up all others.
- **Turns.** Take few frames at a time and handle received ones in between, or the ACKs of
  the phone come late.

- **Pauses.** After a pause give all received frames first, see `../awdl_netif.h`. Frames that
  are still too late are counted in `aa_awdl_status.late`, and cost only themselves.

## Loss

Simulated MB/s of `/Upload` at 12 Mbit/s for a 3 MB photo by `test_awdl_send.py`, one run each,
with the phone there in 15 or 8 of 16 slots. Each frame is lost by itself, in both directions.

| Lost frames | 0 % | 1 % | 2 % | 3 % | 5 % | 10 % |
| --- | --- | --- | --- | --- | --- | --- |
| `shared` 0, 15 slots | 1.07 | 1.04 | 0.95 | 0.85 | 0.59 | 0.21 |
| `shared` 0, 8 slots | 0.57 | 0.55 | 0.54 | 0.45 | 0.31 | 0.11 |
| `shared` 2, 15 slots | 1.07 | 1.05 | 1.03 | 1.04 | 1.02 | 0.95 |
| `shared` 2, 8 slots | 0.57 | 0.57 | 0.55 | 0.56 | 0.55 | 0.53 |

Real losses come in bursts. In another simulation, with 90 % lost for 50 ms about once a second,
`shared` 2 gave 0.94 and 0.55. This needs the timers of `lwip_port/lwipopts.h`, the repeats of
`lwip_stream.h` and `aa_awdl_netif_present`, so that time without the phone is not taken for a
loss: without loss under 1 % of the data is then sent twice. None of it was measured with a phone.
