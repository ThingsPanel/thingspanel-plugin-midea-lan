// Copyright (C) 2026 ThingsPanel contributors
// SPDX-License-Identifier: Apache-2.0
package midea

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"testing"
	"testing/iotest"
)

func binaryFixture(t *testing.T, s string) []byte {
	t.Helper()
	buf, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return buf
}

func TestIndependentWireFixtures(t *testing.T) {
	query := binaryFixture(t, testQuery)
	if !bytes.Equal(query, Query()) {
		t.Fatal("AC status request changed")
	}
	v2 := binaryFixture(t, sampleV2)
	v3 := binaryFixture(t, sampleV3)
	session := make([]byte, 32)
	for i := range session {
		session[i] = byte(i)
	}
	envelope, err := DecodeV3(v3, session)
	if err != nil || !bytes.Equal(envelope, v2) {
		t.Fatal("V3 interoperability", err)
	}
	plain, err := DecodeV2(v2, 7711223344)
	if err != nil || !bytes.Equal(plain, query) {
		t.Fatal("V2 interoperability", err)
	}
	if _, err = DecodeV2(v2, 7711223345); err == nil {
		t.Fatal("unrelated device accepted")
	}
	if _, err = DecodeV3(v3, make([]byte, 32)); err == nil {
		t.Fatal("different session accepted")
	}
	for version, packet := range map[int][]byte{2: v2, 3: v3} {
		for i := range packet {
			changed := bytes.Clone(packet)
			changed[i] ^= 1
			if version == 2 {
				_, err = DecodeV2(changed, 7711223344)
			} else {
				_, err = DecodeV3(changed, session)
			}
			if err == nil {
				t.Fatalf("V%d failed to reject changed byte %d", version, i)
			}
			if _, err := ReadPacket(bytes.NewReader(packet[:i]), version); err == nil {
				t.Fatalf("truncated V%d accepted", version)
			}
		}
		r := iotest.OneByteReader(io.MultiReader(bytes.NewReader(packet), bytes.NewReader(packet)))
		for range 2 {
			got, err := ReadPacket(r, version)
			if err != nil || !bytes.Equal(got, packet) {
				t.Fatalf("V%d stream framing error", version)
			}
		}
	}
}

func TestAuthorizedHandshakeAndPacketSizes(t *testing.T) {
	for _, size := range []int{16, 32} {
		token := make([]byte, 32)
		key := make([]byte, size)
		nonce := make([]byte, 32)
		for _, b := range [][]byte{token, key, nonce} {
			if _, err := rand.Read(b); err != nil {
				t.Fatal(err)
			}
		}
		request := HandshakeRequest(token)
		if len(request) != 40 || !bytes.Equal(request[:6], []byte{131, 112, 0, 32, 32, 0}) || !bytes.Equal(request[8:], token) {
			t.Fatal("wrong handshake")
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		challenge := make([]byte, 72)
		copy(challenge, []byte{131, 112, 0, 64, 32, 1, 0, 1})
		cipher.NewCBCEncrypter(block, make([]byte, 16)).CryptBlocks(challenge[8:40], nonce)
		digest := sha256.Sum256(nonce)
		copy(challenge[40:], digest[:])
		session, err := LocalKey(challenge, key)
		if err != nil || len(session) != size {
			t.Fatal("handshake failed")
		}
		for i, k := range key {
			if session[i]^nonce[i] != k {
				t.Fatal("session does not match challenge")
			}
		}
		challenge[71] ^= 32
		if _, err = LocalKey(challenge, key); err == nil {
			t.Fatal("invalid handshake accepted")
		}
		for n := 0; n <= 80; n++ {
			payload := bytes.Repeat([]byte{byte(n)}, n)
			for _, kind := range []byte{3, 6} {
				wire, err := EncodeV3(session, uint16(n), payload, kind)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := DecodeV3(wire, session)
				if err != nil || !bytes.Equal(raw, payload) {
					t.Fatalf("V3 payload mismatch for length %d", n)
				}
			}
		}
	}
}

func TestTemperatureFieldsAndFrameBoundaries(t *testing.T) {
	body := make([]byte, 20)
	body[0] = 192
	body[1] = 1
	body[2] = 0x58
	body[3] = 102
	body[11], body[12], body[13], body[15] = 39, 255, 8, 3
	wire := Frame(body, 3)
	sample, err := ParseState(wire)
	if err != nil || sample["power"] != 1 || sample["fan_speed"] != 102 || sample["target_temperature"] != 20.5 || sample["indoor_temperature"] != -5.3 {
		t.Fatalf("bad sensor sample %v %v", sample, err)
	}
	if _, exists := sample["outdoor_temperature"]; exists {
		t.Fatal("missing probe reported")
	}
	for i := range wire {
		if _, err := ParseState(wire[:i]); err == nil {
			t.Fatalf("accepted %d-byte prefix", i)
		}
	}
	bad := bytes.Clone(wire)
	bad[2] = 0xca
	bad[len(bad)-1] = checksum(bad[1 : len(bad)-1])
	wire[12] ^= 8
	for _, b := range [][]byte{bad, wire, Frame(body, 4), Frame(body, 2), Frame(body[:19], 3)} {
		if _, err := ParseState(b); err == nil {
			t.Fatal("unexpected AC frame accepted")
		}
	}
	body[10], body[11], body[12], body[15] = 4, 101, 112, 0x67
	sample, err = ParseState(Frame(body, 3))
	if err != nil || sample["fahrenheit"] != 1 || sample["indoor_temperature"] != 25.5 || sample["outdoor_temperature"] != 31.0 {
		t.Fatal("incorrect Fahrenheit sensor handling", sample, err)
	}
}

func TestInvalidRecordLengths(t *testing.T) {
	for _, version := range []int{2, 3} {
		wire := []byte{0x5a, 0x5a, 1, 0x11, 255, 255}
		if version == 3 {
			wire = []byte{131, 112, 255, 255, 32, 3}
		}
		if _, err := ReadPacket(bytes.NewReader(wire), version); err == nil {
			t.Fatal("oversized record accepted")
		}
		for n := 0; n < 128; n++ {
			b := make([]byte, n)
			if _, err := DecodeV2(b, 1); err == nil {
				t.Fatal("invalid V2")
			}
			if _, err := DecodeV3(b, nil); err == nil {
				t.Fatal("invalid V3")
			}
			if _, err := LocalKey(b, nil); err == nil {
				t.Fatal("invalid handshake")
			}
			if _, err := ParseState(b); err == nil {
				t.Fatal("invalid state")
			}
		}
	}
}
