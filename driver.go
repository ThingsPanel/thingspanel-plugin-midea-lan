// Copyright (C) 2026 ThingsPanel contributors
// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/ThingsPanel/thingspanel-plugin-midea-lan/internal/midea"
)

func Schema() map[string]any {
	return map[string]any{"type": "object", "title": "美的局域网空调（只读）", "required": []string{"source_id", "host", "device_id"}, "properties": map[string]any{
		"source_id":  map[string]any{"type": "string", "title": "接入点唯一编号"},
		"host":       map[string]any{"type": "string", "title": "空调 IP 或主机名"},
		"port":       map[string]any{"type": "integer", "title": "TCP 端口", "default": 6444, "minimum": 1, "maximum": 65535},
		"device_id":  map[string]any{"type": "string", "title": "设备号（十进制，48 位无符号整数）", "pattern": "^[1-9][0-9]{0,14}$"},
		"version":    map[string]any{"type": "integer", "title": "局域网协议版本（默认 V3）", "enum": []int{2, 3}, "default": 3},
		"token":      map[string]any{"type": "string", "title": "V3 已授权设备 token（十六进制）", "format": "password"},
		"key":        map[string]any{"type": "string", "title": "V3 已授权设备 key（十六进制）", "format": "password"},
		"timeout_ms": map[string]any{"type": "integer", "title": "单次总超时（毫秒）", "default": 3000, "minimum": 100, "maximum": 10000},
	}}
}

type settings struct {
	host, remote  string
	id            uint64
	port, version int
	timeout       time.Duration
	token, key    []byte
}

func integer(cfg map[string]any, k string, def, low, high int) (int, error) {
	x, ok := cfg[k]
	if !ok {
		return def, nil
	}
	var n int
	switch v := x.(type) {
	case int:
		n = v
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v != math.Trunc(v) || v < float64(low) || v > float64(high) {
			return 0, fmt.Errorf("%s must be an integer in %d..%d", k, low, high)
		}
		n = int(v)
	default:
		return 0, fmt.Errorf("%s must be an integer", k)
	}
	if n < low || n > high {
		return 0, fmt.Errorf("%s out of range", k)
	}
	return n, nil
}

func config(cfg map[string]any) (settings, error) {
	var s settings
	if source := value(cfg, "source_id"); source == "" || len(source) > 128 {
		return s, fmt.Errorf("source_id is required (up to 128 bytes)")
	}
	s.host = value(cfg, "host")
	if s.host == "" || len(s.host) > 253 || strings.ContainsAny(s.host, "/\\\r\n\t @?#") {
		return s, fmt.Errorf("host must be a plain IP address or hostname")
	}
	if net.ParseIP(s.host) == nil {
		for _, label := range strings.Split(s.host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return s, fmt.Errorf("invalid host")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
					return s, fmt.Errorf("invalid host")
				}
			}
		}
	}
	s.remote = value(cfg, "device_id")
	id, err := strconv.ParseUint(s.remote, 10, 48)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != s.remote {
		return s, fmt.Errorf("device_id must be a canonical decimal string in 1..281474976710655")
	}
	s.id = id
	if remote := value(cfg, "remote_id"); remote != "" && remote != s.remote {
		return s, fmt.Errorf("remote_id does not match device_id")
	}
	s.port, err = integer(cfg, "port", 6444, 1, 65535)
	if err != nil {
		return s, err
	}
	s.version, err = integer(cfg, "version", 3, 2, 3)
	if err != nil {
		return s, err
	}
	n, err := integer(cfg, "timeout_ms", 3000, 100, 10000)
	if err != nil {
		return s, err
	}
	s.timeout = time.Duration(n) * time.Millisecond
	if s.version == 3 {
		s.token, err = hex.DecodeString(value(cfg, "token"))
		if err != nil || len(s.token) != 32 {
			return s, fmt.Errorf("V3 requires an authorized 32-byte hex token")
		}
		s.key, err = hex.DecodeString(value(cfg, "key"))
		if err != nil || (len(s.key) != 16 && len(s.key) != 32) {
			return s, fmt.Errorf("V3 requires an authorized 16- or 32-byte hex key")
		}
	}
	return s, nil
}

// A single device accepts one control connection. Serialize all local reads;
// the deadline includes waiting for this gate, connecting, handshake and reply.
var sessionGate = make(chan struct{}, 1)

func readState(ctx context.Context, s settings) (map[string]any, error) {
	defer clear(s.token)
	defer clear(s.key)
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	select {
	case sessionGate <- struct{}{}:
		defer func() { <-sessionGate }()
	case <-ctx.Done():
		return nil, fmt.Errorf("Midea read canceled or timed out")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(s.host, strconv.Itoa(s.port)))
	if err != nil {
		return nil, fmt.Errorf("Midea connection failed or timed out")
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("Midea deadline setup failed")
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var local []byte
	if s.version == 3 {
		if err = writePacket(conn, midea.HandshakeRequest(s.token)); err != nil {
			return nil, fmt.Errorf("Midea handshake write failed")
		}
		p, e := midea.ReadPacket(conn, 3)
		if e != nil {
			return nil, fmt.Errorf("Midea handshake reply failed or timed out")
		}
		local, err = midea.LocalKey(p, s.key)
		if err != nil {
			return nil, fmt.Errorf("Midea handshake rejected: credentials or response invalid")
		}
		defer clear(local)
	}
	p := midea.EncodeV2(s.id, midea.Query())
	if s.version == 3 {
		p, err = midea.EncodeV3(local, 2, p, 6)
		if err != nil {
			return nil, fmt.Errorf("Midea request encoding failed")
		}
	}
	if err = writePacket(conn, p); err != nil {
		return nil, fmt.Errorf("Midea query write failed")
	}
	for attempt := 0; attempt < 12; attempt++ {
		p, err = midea.ReadPacket(conn, s.version)
		if err != nil {
			return nil, fmt.Errorf("Midea reply failed or timed out")
		}
		if s.version == 3 {
			p, err = midea.DecodeV3(p, local)
			if err != nil {
				return nil, fmt.Errorf("Midea encrypted reply failed validation")
			}
		}
		f, e := midea.DecodeV2(p, s.id)
		if e != nil {
			return nil, fmt.Errorf("Midea reply identity or integrity invalid")
		}
		kind, _, e := midea.ParseFrame(f)
		if e != nil {
			return nil, fmt.Errorf("Midea AC frame invalid")
		}
		// Do not confuse unsolicited status/heartbeat messages with a query reply.
		if kind != 3 {
			continue
		}
		out, e := midea.ParseState(f)
		if e != nil {
			return nil, fmt.Errorf("Midea AC status unsupported or incomplete")
		}
		return out, nil
	}
	return nil, fmt.Errorf("Midea query response missing")
}

func writePacket(conn net.Conn, p []byte) error {
	for len(p) > 0 {
		n, err := conn.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("empty write")
		}
		p = p[n:]
	}
	return nil
}

func Discover(ctx context.Context, cfg map[string]any) ([]Device, error) {
	s, err := config(cfg)
	if err != nil {
		return nil, err
	}
	if _, err = readState(ctx, s); err != nil {
		return nil, err
	}
	return []Device{{ID: s.remote, Name: "美的空调 " + s.remote, Description: "局域网 AC 0xAC，只读状态采集"}}, nil
}

func Collect(ctx context.Context, cfg map[string]any) (map[string]map[string]any, error) {
	s, err := config(cfg)
	if err != nil {
		return nil, err
	}
	out, err := readState(ctx, s)
	if err != nil {
		return nil, err
	}
	return map[string]map[string]any{s.remote: out}, nil
}
