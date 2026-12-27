// Copyright (C) 2026 Feiyu
// Copyright (C) 2026 ThingsPanel contributors
// SPDX-License-Identifier: GPL-3.0-only
// Modified 2026-12-27: Go tests using MiHomeHub's public V2/status fixtures.
package midea

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"reflect"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func random(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUpstreamV2Fixture(t *testing.T) {
	p := unhex(t, "5a5a01116800208000000000000000000000000060ca0000000e0000000000000000000001000000c6a90377a364cb55af337259514c6f96bf084e8c7a899b50b68920cdea36cecf11c882a88861d1f46cd87912f201218c66151f0c9fbe5941c5384e707c36ff76")
	want := unhex(t, "aa22ac00000000000303c0014566000000300010045cff2070000000000000008bed19")
	f, err := DecodeV2(p, 15393162840672)
	if err != nil || !bytes.Equal(f, want) {
		t.Fatalf("fixture decode: %v %x", err, f)
	}
	for _, change := range []string{"signature", "device", "length", "ciphertext"} {
		t.Run(change, func(t *testing.T) {
			q := bytes.Clone(p)
			id := uint64(15393162840672)
			switch change {
			case "signature":
				q[len(q)-1] ^= 1
			case "device":
				id++
			case "length":
				q[4]++
			case "ciphertext":
				q[40] ^= 1
			}
			if _, err := DecodeV2(q, id); err == nil {
				t.Fatal("accepted invalid packet")
			}
		})
	}
}

func TestUpstreamStateFixture(t *testing.T) {
	f := unhex(t, "aa22ac00000000000303c0014566000000300010045eff00000000000000000069fdb9")
	x, err := ParseState(f)
	if err != nil {
		t.Fatal(err)
	}
	if x["target_temperature"] != 21.0 || x["indoor_temperature"] != 22.0 || x["power"] != 1 || x["fan_speed"] != 102 {
		t.Fatalf("unexpected state %v", x)
	}
	if _, ok := x["outdoor_temperature"]; ok {
		t.Fatal("invented absent temperature")
	}
	for i := range f {
		if _, err := ParseState(f[:i]); err == nil {
			t.Fatalf("accepted truncation %d", i)
		}
	}
	f[len(f)-1] ^= 1
	if _, err = ParseState(f); err == nil {
		t.Fatal("accepted wrong checksum")
	}
}

func TestQueryAndOptionalState(t *testing.T) {
	kind, p, err := ParseFrame(Query())
	if err != nil || kind != 3 || len(p) != 21 || p[0] != 0x41 || p[1] != 0x81 || p[7] != 2 || p[20] != 3 {
		t.Fatalf("bad read query %x %v", p, err)
	}
	q := Query()
	if q[len(q)-2] != crc8(q[10:len(q)-2]) {
		t.Fatal("query CRC")
	}
	body := make([]byte, 20)
	body[0] = 0xc0
	body[2] = 0x58
	body[3] = 60
	body[11] = 39
	body[12] = 255
	body[13] = 8
	body[15] = 3
	x, err := ParseState(Frame(body, 3))
	if err != nil {
		t.Fatal(err)
	}
	if x["target_temperature"] != 20.5 || x["indoor_temperature"] != -5.3 {
		t.Fatal(x)
	}
	body[10] = 4
	body[11] = 100
	body[15] = 6
	x, err = ParseState(Frame(body, 3))
	if err != nil || x["fahrenheit"] != 1 || x["indoor_temperature"] != 25.5 {
		t.Fatal(x, err)
	}
	for _, f := range [][]byte{Frame(body, 2), Frame(body, 4), Frame(body[:19], 3)} {
		if _, err = ParseState(f); err == nil {
			t.Fatal("accepted control/report/short body")
		}
	}
	f := Frame(body, 3)
	f[2] = 0xca
	f[len(f)-1] = checksum(f[1 : len(f)-1])
	if _, err = ParseState(f); err == nil {
		t.Fatal("accepted fridge")
	}
}

func TestV3RoundTripAndTampering(t *testing.T) {
	for _, size := range []int{16, 32} {
		key := random(t, size)
		for n := 0; n < 65; n++ {
			payload := random(t, n)
			p, err := EncodeV3(key, 2, payload, 3)
			if err != nil {
				t.Fatal(err)
			}
			x, err := DecodeV3(p, key)
			if err != nil || !bytes.Equal(x, payload) {
				t.Fatal("round trip", n, err)
			}
			if n == 1 {
				for i := range p {
					q := bytes.Clone(p)
					q[i] ^= 1
					if _, err = DecodeV3(q, key); err == nil {
						t.Fatalf("accepted altered byte %d", i)
					}
				}
				if _, err = DecodeV3(p, random(t, size)); err == nil {
					t.Fatal("accepted wrong key")
				}
			}
		}
	}
}

func TestHandshakeVerification(t *testing.T) {
	for _, n := range []int{16, 32} {
		key := random(t, n)
		plain := random(t, 32)
		p := make([]byte, 72)
		copy(p, []byte{0x83, 0x70, 0, 64, 0x20, 1, 0, 1})
		block, _ := aes.NewCipher(key)
		cipher.NewCBCEncrypter(block, make([]byte, 16)).CryptBlocks(p[8:40], plain)
		h := sha256.Sum256(plain)
		copy(p[40:], h[:])
		local, err := LocalKey(p, key)
		if err != nil {
			t.Fatal(err)
		}
		for i := range local {
			if local[i] != plain[i]^key[i] {
				t.Fatal("local key mismatch")
			}
		}
		p[40] ^= 1
		if _, err = LocalKey(p, key); err == nil {
			t.Fatal("accepted unverified handshake")
		}
	}
	token := random(t, 32)
	p := HandshakeRequest(token)
	if len(p) != 40 || p[5] != 0 || binary.BigEndian.Uint16(p[2:4]) != 32 || !bytes.Equal(p[8:], token) {
		t.Fatal("bad handshake request")
	}
}

type byteReader struct{ io.Reader }

func (r byteReader) Read(p []byte) (int, error) { return r.Reader.Read(p[:1]) }

func TestPacketBoundaries(t *testing.T) {
	p := EncodeV2(42, Query())
	q := EncodeV2(42, Query())
	r := byteReader{bytes.NewReader(append(bytes.Clone(p), q...))}
	for i := 0; i < 2; i++ {
		got, err := ReadPacket(r, 2)
		if err != nil || !reflect.DeepEqual(got, p) && i == 0 {
			t.Fatal("fragmented read", err)
		}
	}
	for i := 0; i < len(p); i++ {
		if _, err := ReadPacket(bytes.NewReader(p[:i]), 2); err == nil {
			t.Fatal("accepted truncated packet", i)
		}
	}
	for _, h := range [][]byte{{0x5a, 0x5a, 1, 0x11, 0xff, 0xff}, {0x83, 0x70, 0xff, 0xff, 0x20, 3}, {0x5a, 0x5a, 1, 0x11, 0, 0}} {
		v := 2
		if h[0] == 0x83 {
			v = 3
		}
		if _, err := ReadPacket(bytes.NewReader(h), v); err == nil {
			t.Fatal("accepted bad length")
		}
	}
}

func TestShortInputsDoNotPanic(t *testing.T) {
	for n := 0; n < 100; n++ {
		b := make([]byte, n)
		_, _ = DecodeV2(b, 42)
		_, _ = DecodeV3(b, nil)
		_, _ = LocalKey(b, nil)
		_, _ = ParseState(b)
	}
}
