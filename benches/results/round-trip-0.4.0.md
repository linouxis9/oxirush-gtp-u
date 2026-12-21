# Why the round trip is slower than in 0.3

A round trip between two endpoints over loopback took 18.0 µs with the code of
0.3.0, and 23.6 µs at commit e31bc72. Two changes explain most of the added
instructions:

| Change | Commit | Instructions added per round trip |
|---|---|---|
| Linux reports the ECN field of each datagram, so that congestion marks pass through the tunnel | f6b22cb | 4,087 |
| One system call reads up to 32 datagrams, but must prepare 32 message headers each time | e31bc72 | 5,567 |

The second change saves system calls on a busy endpoint. It costs time when each read
finds a single datagram, as here.

## How it was measured

`benches/compare.sh` ran the case `round-trip` for each build in turn: one G-PDU
of 1,400 octets each way, 20,000 times, on one CPU. Cycles and instructions are
from `perf stat`, user and kernel, without the start of the program. The machine
was a KVM guest of an Intel Xeon E5-2680 v4 with Linux 7.0 and Rust 1.100.0.

## The main steps

Medians of three rounds. The machine was 1.1 to 2.2 CPUs busy with other work
before 11 of the 12 runs:

| Commit | Time | Cycles | Instructions | Peak memory | Instructions of each round |
|---|---|---|---|---|---|
| 04de366, the code of 0.3.0 | 18.0 µs | 49,643 | 47,423 | 2,968 KiB | 47,419, 47,440, 47,423 |
| 8ad4171 | 21.1 µs | 57,728 | 51,542 | 3,800 KiB | 51,551, 51,538, 51,542 |
| e31bc72 | 23.6 µs | 59,953 | 57,109 | 7,380 KiB | 57,086, 57,109, 57,121 |
| 201c5af | 22.9 µs | 64,160 | 58,795 | 7,388 KiB | 58,795, 58,806, 58,790 |

## Every step

One round of the commits before and after each step, on a machine that was less
than 0.8 CPUs busy with other work:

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

Commit 92a20a3 brings the peak memory back to about 3.9 MiB.

The time also rises by 2.9 µs from e33b367 to 3b7a2ce, with the same number of
instructions. Between them, the benchmark started to build the crate with more
features. The next table measures these features.

## The features of the benchmark

Medians of three rounds, on a machine that was less than 0.8 CPUs busy:

| Build | Time | Instructions | Peak memory | Time of each round |
|---|---|---|---|---|
| e33b367 | 18.0 µs | 47,449 | 3,040 KiB | 17.7, 18.0, 18.0 µs |
| e33b367, with `ebpf` and tokio's `rt-multi-thread` | 18.6 µs | 47,516 | 3,800 KiB | 18.6, 18.2, 21.2 µs |
| 8ad4171, with the feature `endpoint` alone | 22.0 µs | 51,536 | 3,012 KiB | 18.6, 22.0, 25.7 µs |
| 8ad4171 | 19.7 µs | 51,566 | 3,752 KiB | 19.5, 19.7, 20.2 µs |

They add 0.6 µs at most, which is within the spread of the rounds. So the slower
round trip comes from the crate itself.
