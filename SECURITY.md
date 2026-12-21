# Security policy

## Report a vulnerability

Please do not open a public issue. Open the
[Security tab](https://github.com/linouxis9/oxirush-gtp-u/security) and choose
**Report a vulnerability**. The report stays private, and the answer comes there.

Include, if you can:

- The version or commit, the features, the target, and the Rust and Linux
  versions.
- A test or a short program that shows the problem.
- What happened, and what you expected.
- The clause of the specification, if it matters.

A fix comes in a new release, with an advisory that credits you unless you ask
otherwise. There is no bug bounty.

## Supported versions

Only the latest release gets fixes.

## Known limits

- GTP-U has no authentication: whoever reaches the socket of an endpoint can send
  packets into its tunnels. This is a property of the protocol, not a
  vulnerability of this crate.
- The features `tun` and `ebpf` need `CAP_NET_ADMIN`, and `ebpf` also needs
  `CAP_BPF` and `CAP_PERFMON`.
- The compiled eBPF programs are committed with their source.
- The crate has had no security audit.
