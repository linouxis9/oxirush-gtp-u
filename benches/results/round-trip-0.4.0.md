# The round trip of an endpoint, from 0.3.0 to 0.4.0

The round trip from an endpoint to the test peer and back, over loopback,
took 18.0 µs with the code of 0.3.0 and 23.6 µs at e31bc72. These
runs say which commits of 0.4.0 added instructions to it, and how many.
The README's table gives the round trip of the release.

## Method

`benches/compare.sh` on core 3 of a KVM guest of an Intel Xeon E5-2680 v4
(Linux 7.0, Rust 1.100.0), with its list of cases cut to `round-trip` and
`ROUNDS=1`, run once for each build in a round. The builds take turns, in
an order reversed every other round, and no other benchmark runs beside
them; each run is followed by a pause of 60 s. A round trip is one G-PDU
of 1,400 octets each way, the case `round-trip` of `src/bin/compare.rs`.

- The time is the mean of a run of 20,000 round trips.
- Cycles and instructions per round trip are those of `perf stat`, user
  and kernel, between a run of 20,000 round trips and one of 40,000, which
  leaves out the start of the program.
- The peak memory is the largest resident set of the whole program.

Core 3 was idle before each run. go-gtp's round trip, run beside each
build of the first table, took 37.7 to 42.2 µs and 91,106 to 94,675
instructions.

## Three rounds

The rest of the machine was 1.1 to 2.2 CPUs busy before 11 of the 12 runs.
Medians of three rounds, then the three counts of instructions:

| Commit | Time | Cycles | Instructions | Peak memory | Instructions of each round |
|---|---|---|---|---|---|
| 04de366, the code of 0.3.0 | 18.0 µs | 49,643 | 47,423 | 2,968 KiB | 47,419, 47,440, 47,423 |
| 8ad4171 | 21.1 µs | 57,728 | 51,542 | 3,800 KiB | 51,551, 51,538, 51,542 |
| e31bc72 | 23.6 µs | 59,953 | 57,109 | 7,380 KiB | 57,086, 57,109, 57,121 |
| 201c5af | 22.9 µs | 64,160 | 58,795 | 7,388 KiB | 58,795, 58,806, 58,790 |

## One round, between them

The rest of the machine was under 0.8 CPUs busy. One round of the
commits on both sides of each step:

| Commit | Time | Cycles | Instructions | Peak memory |
|---|---|---|---|---|
| 04de366, the code of 0.3.0 | 18.2 µs | 44,742 | 47,423 | 3,012 KiB |
| e33b367 | 17.8 µs | 68,975 | 47,518 | 3,028 KiB |
| 3b7a2ce | 20.7 µs | 56,470 | 47,455 | 3,868 KiB |
| f6b22cb, the ECN field of each datagram received | 20.2 µs | 58,294 | 51,542 | 3,900 KiB |
| d3e04f4 | 20.3 µs | 58,114 | 51,547 | 3,840 KiB |
| 8ad4171 | 19.9 µs | 55,370 | 51,544 | 3,804 KiB |
| e31bc72, the reads of up to 32 datagrams a call | 21.4 µs | 72,805 | 57,263 | 7,372 KiB |
| e6b749b | 23.9 µs | 62,138 | 57,370 | 7,384 KiB |
| 0143be3 | 22.7 µs | 69,932 | 57,711 | 7,408 KiB |
| d557760 | 22.8 µs | 59,156 | 57,713 | 7,404 KiB |
| edc8ab1 | 21.9 µs | 64,663 | 57,669 | 7,548 KiB |
| 201c5af | 22.6 µs | 65,582 | 58,777 | 7,376 KiB |

Two commits add instructions: f6b22cb, which asks Linux for the ECN field
of each datagram received (ancillary data), adds 4,087 a round trip, and
e31bc72, which prepares 32 message headers for each read, adds 5,719 here
and 5,567 in the medians of the three rounds. The peak memory doubles at
e31bc72 too, which 92a20a3 brings back to about 3.9 MiB. In this round
the time rises by 2.9 µs from e33b367 to 3b7a2ce at the same
instructions. Between them, from 54f7088 on, the benchmark builds the
crate with the feature `ebpf` and tokio with `rt-multi-thread`, as Cargo
unifies the features of its programs, and the program `compare` grows
from 745 KB to 1.8 MB: the next table measures those features.

## The features of the benchmark

The rest of the machine was under 0.8 CPUs busy. Medians of three
rounds, then the three times:

| Build | Time | Instructions | Peak memory | Time of each round |
|---|---|---|---|---|
| e33b367 | 18.0 µs | 47,449 | 3,040 KiB | 17.7, 18.0, 18.0 µs |
| e33b367, with `ebpf` and tokio's `rt-multi-thread` | 18.6 µs | 47,516 | 3,800 KiB | 18.6, 18.2, 21.2 µs |
| 8ad4171, with the feature `endpoint` alone | 22.0 µs | 51,536 | 3,012 KiB | 18.6, 22.0, 25.7 µs |
| 8ad4171 | 19.7 µs | 51,566 | 3,752 KiB | 19.5, 19.7, 20.2 µs |

The features of the benchmark add 0.6 µs to the round trip of e33b367 and
none to that of 8ad4171, within the spread of the rounds: the rise of the
round trip is in the crate's code.
