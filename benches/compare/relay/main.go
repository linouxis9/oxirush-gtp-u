// The side of go-gtp in the fast path's benchmark (../../src/bin/fast_path,
// `--backend go-gtp`): a gNB's user plane in userspace over go-gtp's
// UPlaneConn, which carries each tunnel's G-PDUs to its TUN or TAP and what
// Linux sends there to the tunnel's peer.
//
//	relay ADDRESS:PORT READERS tun|tap < TUNNELS
//
// Each line of the standard input is a tunnel: the name of its device, its
// local TEID, the peer's TEID and the peer's address and port, the TEIDs in
// hexadecimal. The relay makes the devices, says "ready" on its standard
// output once each has its reader, and runs until it is killed. READERS
// goroutines read the G-PDUs that the connection hands over (ReadFromGTP);
// each device has one more, which reads it.
package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/wmnsk/go-gtp/gtpv1"
	"golang.org/x/sys/unix"
)

type tunnel struct {
	dev   *os.File
	teid  uint32
	local uint32
	peer  net.Addr
}

func main() {
	kinds := map[string]uint16{"tun": unix.IFF_TUN, "tap": unix.IFF_TAP}
	if len(os.Args) != 4 || kinds[os.Args[3]] == 0 {
		fmt.Fprintln(os.Stderr, "usage: relay ADDRESS:PORT READERS tun|tap < TUNNELS")
		os.Exit(2)
	}
	local, err := net.ResolveUDPAddr("udp", os.Args[1])
	check(err)
	readers, err := strconv.Atoi(os.Args[2])
	check(err)

	var tunnels []*tunnel
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 4 {
			fmt.Fprintf(os.Stderr, "relay: a tunnel is NAME LOCAL-TEID PEER-TEID PEER, not %q\n", scanner.Text())
			os.Exit(2)
		}
		peer, err := net.ResolveUDPAddr("udp", fields[3])
		check(err)
		tunnels = append(tunnels, &tunnel{
			dev:   open(fields[0], kinds[os.Args[3]]),
			local: hex(fields[1]),
			teid:  hex(fields[2]),
			peer:  peer,
		})
	}
	check(scanner.Err())

	conn := gtpv1.NewUPlaneConn(local)
	conn.DisableErrorIndication()
	go func() { check(conn.ListenAndServe(context.Background())) }()
	receiveBuffer(local.Port)

	byTEID := make(map[uint32]*tunnel, len(tunnels))
	for _, t := range tunnels {
		byTEID[t.local] = t
		go uplink(conn, t)
	}
	for range readers {
		go downlink(conn, byTEID)
	}
	fmt.Println("ready")
	select {}
}

// Give the socket on port the receive buffer that an endpoint of this crate
// asks for, 8 MiB. go-gtp keeps Linux's default, which holds about 90 G-PDUs
// of 1,400 octets, fewer than the generators send at once, and has no call for
// it: the socket is found among the descriptors, once go-gtp has made it.
func receiveBuffer(port int) {
	for {
		for fd := range 1 << 10 {
			address, err := unix.Getsockname(fd)
			if err != nil {
				continue
			}
			if at, ok := address.(*unix.SockaddrInet4); ok && at.Port == port {
				check(unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8<<20))
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
}

// What Linux sends to the device goes to the tunnel's peer.
func uplink(conn *gtpv1.UPlaneConn, t *tunnel) {
	buffer := make([]byte, 65535)
	for {
		n, err := t.dev.Read(buffer)
		check(err)
		// A full socket buffer drops the packet, as a device's reader would.
		_, _ = conn.WriteToGTP(t.teid, buffer[:n], t.peer)
	}
}

// What a tunnel brings goes to its device.
func downlink(conn *gtpv1.UPlaneConn, byTEID map[uint32]*tunnel) {
	buffer := make([]byte, 65535)
	for {
		n, _, teid, err := conn.ReadFromGTP(buffer)
		check(err)
		if t, ok := byTEID[teid]; ok {
			_, _ = t.dev.Write(buffer[:n])
		}
	}
}

// The TUN or TAP NAME, made without its packet information header and read
// through Go's poller.
func open(name string, kind uint16) *os.File {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	check(err)
	var request [unix.IFNAMSIZ + 64]byte
	copy(request[:unix.IFNAMSIZ-1], name)
	*(*uint16)(unsafe.Pointer(&request[unix.IFNAMSIZ])) = kind | unix.IFF_NO_PI
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&request[0])))
	if errno != 0 {
		check(fmt.Errorf("TUNSETIFF %s: %w", name, errno))
	}
	return os.NewFile(uintptr(fd), name)
}

func hex(text string) uint32 {
	value, err := strconv.ParseUint(text, 16, 32)
	check(err)
	return uint32(value)
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "relay:", err)
		os.Exit(1)
	}
}
