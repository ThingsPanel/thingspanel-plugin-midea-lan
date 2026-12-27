// Copyright (C) 2026 ThingsPanel contributors
// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ThingsPanel/thingspanel-plugin-midea-lan/internal/midea"
	sdk "github.com/thingspanel/device-connector-sdk-go"
)

func testRandom(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// Independent handshake response construction; credentials are randomly generated
// per test, exist only in memory and are never included in fixtures or errors.
func testServer(t *testing.T, version int, mode string) map[string]any {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	token, key := testRandom(t, 32), testRandom(t, 32)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if mode == "silent" {
					var b [1024]byte
					for {
						if _, err := c.Read(b[:]); err != nil {
							return
						}
					}
				}
				var local []byte
				if version == 3 {
					p, err := midea.ReadPacket(c, 3)
					if err != nil || p[5] != 0 || len(p) != 40 || subtle.ConstantTimeCompare(p[8:], token) != 1 {
						return
					}
					plain := make([]byte, 32)
					if _, err = rand.Read(plain); err != nil {
						return
					}
					local = make([]byte, 32)
					for i := range local {
						local[i] = plain[i] ^ key[i]
					}
					response := make([]byte, 72)
					copy(response, []byte{0x83, 0x70, 0, 64, 0x20, 1, 0, 1})
					block, _ := aes.NewCipher(key)
					cipher.NewCBCEncrypter(block, make([]byte, 16)).CryptBlocks(response[8:40], plain)
					sig := sha256.Sum256(plain)
					copy(response[40:], sig[:])
					if mode == "bad-handshake" {
						response[40] ^= 1
					}
					if writePacket(c, response) != nil {
						return
					}
				}
				p, err := midea.ReadPacket(c, version)
				if err != nil {
					return
				}
				if version == 3 {
					if p[5]&15 != 6 {
						return
					}
					p, err = midea.DecodeV3(p, local)
					if err != nil {
						return
					}
				}
				f, err := midea.DecodeV2(p, 123456789)
				if err != nil || !bytes.Equal(f, midea.Query()) {
					return
				}
				// State fields are declared explicitly; expected values below do not use ParseState.
				body := make([]byte, 24)
				body[0] = 0xc0
				body[1] = 1
				body[2] = 0x48
				body[3] = 60
				body[7] = 12
				body[11] = 101
				body[12] = 115
				body[15] = 0x55
				id := uint64(123456789)
				if mode == "wrong-id" {
					id++
				}
				frame := midea.Frame(body, 3)
				if mode == "bad-frame" {
					frame[len(frame)-1] ^= 1
				}
				if mode == "wrong-type" {
					frame[2] = 0xca
				}
				if mode == "short-body" {
					frame = midea.Frame(body[:19], 3)
				}
				if mode == "report-only" {
					frame = midea.Frame(body, 4)
				}
				pack := func(f []byte) []byte {
					p := midea.EncodeV2(id, f)
					if version == 3 {
						p, _ = midea.EncodeV3(local, 2, p, 3)
					}
					return p
				}
				p = pack(frame)
				if mode == "bad-signature" {
					p[len(p)-1] ^= 1
				}
				if mode == "truncated" {
					p = p[:len(p)/2]
				}
				if mode == "oversized" {
					if version == 3 {
						p = []byte{0x83, 0x70, 0xff, 0xff, 0x20, 3}
					} else {
						p = []byte{0x5a, 0x5a, 1, 0x11, 0xff, 0xff}
					}
				}
				if mode == "report-first" {
					p = append(pack(midea.Frame(body, 4)), p...)
				}
				for len(p) > 0 {
					n := 3
					if n > len(p) {
						n = len(p)
					}
					if writePacket(c, p[:n]) != nil {
						return
					}
					p = p[n:]
				}
			}(conn)
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return map[string]any{"source_id": "test-ac", "host": "127.0.0.1", "port": addr.Port, "device_id": "123456789", "version": version, "timeout_ms": 1000, "token": hex.EncodeToString(token), "key": hex.EncodeToString(key)}
}

func TestDiscoverAndCollectV2V3(t *testing.T) {
	for _, version := range []int{2, 3} {
		for _, mode := range []string{"ok", "report-first"} {
			t.Run(fmt.Sprintf("v%d/%s", version, mode), func(t *testing.T) {
				cfg := testServer(t, version, mode)
				devices, err := Discover(context.Background(), cfg)
				if err != nil || len(devices) != 1 || devices[0].ID != "123456789" {
					t.Fatal(devices, err)
				}
				for _, d := range devices {
					if strings.Contains(d.Description, value(cfg, "token")) || strings.Contains(d.Description, value(cfg, "key")) {
						t.Fatal("credential exposure")
					}
				}
				data, err := Collect(context.Background(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				want := map[string]any{"power": 1, "mode": 2, "target_temperature": 24.0, "fan_speed": 60, "swing_mode": 12, "eco": 0, "turbo": 0, "sleep": 0, "fahrenheit": 0, "error_code": 0, "indoor_temperature": 25.5, "outdoor_temperature": 32.5}
				if !reflect.DeepEqual(data["123456789"], want) {
					t.Fatalf("want %v got %v", want, data)
				}
			})
		}
	}
}

func TestInvalidRepliesNeverReturnTelemetry(t *testing.T) {
	for _, version := range []int{2, 3} {
		for _, mode := range []string{"wrong-id", "bad-frame", "wrong-type", "short-body", "report-only", "bad-signature", "truncated", "oversized"} {
			t.Run(fmt.Sprintf("v%d/%s", version, mode), func(t *testing.T) {
				cfg := testServer(t, version, mode)
				data, err := Collect(context.Background(), cfg)
				if err == nil || len(data) != 0 {
					t.Fatal("invalid reply returned data", data, err)
				}
				if strings.Contains(err.Error(), value(cfg, "token")) || strings.Contains(err.Error(), value(cfg, "key")) {
					t.Fatal("credential exposure")
				}
			})
		}
	}
}

func TestCredentialsRequiredAndVerified(t *testing.T) {
	for _, mode := range []string{"missing-token", "bad-token", "missing-key", "bad-key", "bad-handshake"} {
		t.Run(mode, func(t *testing.T) {
			cfg := testServer(t, 3, mode)
			switch mode {
			case "missing-token":
				delete(cfg, "token")
			case "bad-token":
				cfg["token"] = hex.EncodeToString(testRandom(t, 32))
			case "missing-key":
				delete(cfg, "key")
			case "bad-key":
				cfg["key"] = hex.EncodeToString(testRandom(t, 32))
			}
			if data, err := Collect(context.Background(), cfg); err == nil || len(data) != 0 {
				t.Fatal("accepted invalid authorization", data, err)
			}
		})
	}
}

func TestConfigurationValidation(t *testing.T) {
	base := map[string]any{"source_id": "ac", "host": "127.0.0.1", "device_id": "123456789", "version": 2}
	for _, tc := range []struct {
		k string
		v any
	}{
		{"source_id", ""}, {"host", "http://localhost"}, {"host", "localhost:6444"}, {"host", "bad\nname"}, {"host", "-bad"}, {"device_id", "0"}, {"device_id", "001"}, {"device_id", "281474976710656"}, {"device_id", 123.0}, {"version", 1}, {"version", 2.5}, {"port", 0}, {"port", 65536}, {"timeout_ms", 99}, {"timeout_ms", 10001}, {"remote_id", "other"},
	} {
		t.Run(tc.k+fmt.Sprint(tc.v), func(t *testing.T) {
			cfg := clone(base)
			cfg[tc.k] = tc.v
			if _, err := config(cfg); err == nil {
				t.Fatal("accepted bad config")
			}
		})
	}
	if s, err := config(base); err != nil || s.port != 6444 || s.timeout != 3*time.Second {
		t.Fatal(s, err)
	}
	form := clone(base)
	form["port"] = "6444"
	form["version"] = "2"
	form["timeout_ms"] = "1000"
	normalized, err := driverConfig(form)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = config(normalized); err != nil {
		t.Fatal(err)
	}
	h := newHandler(sdk.ConnectorInfo{})
	schema, err := h.FormConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	props := schema.Schema["properties"].(map[string]any)
	for _, k := range []string{"token", "key"} {
		if props[k].(map[string]any)["inputType"] != "password" {
			t.Fatal("unmasked", k)
		}
	}
}

func TestDeadlineCancellationAndGate(t *testing.T) {
	cfg := testServer(t, 3, "silent")
	cfg["timeout_ms"] = 100
	start := time.Now()
	if data, err := Collect(context.Background(), cfg); err == nil || len(data) != 0 {
		t.Fatal(data, err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("timeout not bounded")
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	cfg["timeout_ms"] = 3000
	start = time.Now()
	if _, err := Collect(ctx, cfg); err == nil {
		t.Fatal("cancel ignored")
	}
	if time.Since(start) > time.Second {
		t.Fatal("cancel not prompt")
	}
	sessionGate <- struct{}{}
	defer func() { <-sessionGate }()
	cfg["timeout_ms"] = 100
	start = time.Now()
	if _, err := Collect(context.Background(), cfg); err == nil {
		t.Fatal("gate timeout ignored")
	}
	if time.Since(start) > time.Second {
		t.Fatal("gate wait not bounded")
	}
}

// Optional executable simulator acceptance; never accesses the configured host
// without an explicit opt-in variable. Normal tests only bind local loopback.
func TestLiveCase(t *testing.T) {
	host := os.Getenv("MIDEA_LIVE_HOST")
	if host == "" {
		t.Skip("set MIDEA_LIVE_HOST for local simulator acceptance")
	}
	b, err := os.ReadFile("live/case.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Config   map[string]any     `json:"config"`
		RemoteID string             `json:"remote_id"`
		Expected map[string]float64 `json:"expected"`
	}
	if err = json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.Config["host"] = host
	if port := os.Getenv("MIDEA_LIVE_PORT"); port != "" {
		c.Config["port"] = port
	}
	c.Config, err = driverConfig(c.Config)
	if err != nil {
		t.Fatal(err)
	}
	devices, err := Discover(context.Background(), c.Config)
	if err != nil || len(devices) != 1 || devices[0].ID != c.RemoteID {
		t.Fatal(devices, err)
	}
	for i := 0; i < 3; i++ {
		data, err := Collect(context.Background(), c.Config)
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(data[c.RemoteID])
		var numbers map[string]float64
		if err = json.Unmarshal(encoded, &numbers); err != nil {
			t.Fatal(err)
		}
		for k, v := range c.Expected {
			if got, ok := numbers[k]; !ok || got != v {
				t.Fatalf("%s want %v got %v", k, v, got)
			}
		}
	}
}
