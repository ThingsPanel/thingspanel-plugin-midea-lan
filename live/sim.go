// Copyright (C) 2026 ThingsPanel contributors
// SPDX-License-Identifier: Apache-2.0
// Standalone local V2 simulator, no account or device secrets required.
package main

import (
	"fmt"
	"net"
	"os"
	"time"

	"github.com/ThingsPanel/thingspanel-plugin-midea-lan/internal/midea"
)

func main() {
	port := os.Getenv("MIDEA_SIM_PORT")
	if port == "" {
		port = "6444"
	}
	host := os.Getenv("MIDEA_SIM_HOST")
	if host == "" {
		host = "0.0.0.0"
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer listener.Close()
	fmt.Printf("sim-midea-lan V2 AC listening on %s, device_id=123456789\n", listener.Addr())
	for {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		go serve(c)
	}
}

func serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	p, err := midea.ReadPacket(c, 2)
	if err != nil {
		return
	}
	f, err := midea.DecodeV2(p, 123456789)
	if err != nil {
		return
	}
	kind, body, err := midea.ParseFrame(f)
	if err != nil || kind != 3 || len(body) != 21 || body[0] != 0x41 {
		return
	} // No writes.
	state := make([]byte, 24)
	state[0] = 0xc0
	state[1] = 1
	state[2] = 0x48
	state[3] = 60
	state[7] = 12
	state[11] = 101
	state[12] = 115 // 25.5 / 32.5 in the existing protocol scale.
	state[15] = 0x55
	p = midea.EncodeV2(123456789, midea.Frame(state, 3))
	switch os.Getenv("MIDEA_SIM_MODE") {
	case "timeout":
		var b [1]byte
		_, _ = c.Read(b[:])
		return
	case "bad-signature":
		p[len(p)-1] ^= 1
	case "wrong-device":
		p = midea.EncodeV2(987654321, midea.Frame(state, 3))
	case "short":
		p = p[:len(p)/2]
	}
	// Deliberate fragmentation verifies stream framing in a real TCP session.
	for len(p) > 0 {
		n := 7
		if n > len(p) {
			n = len(p)
		}
		written, err := c.Write(p[:n])
		if err != nil || written == 0 {
			return
		}
		p = p[written:]
	}
}
