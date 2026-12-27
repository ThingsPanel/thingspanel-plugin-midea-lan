// Copyright (C) 2026 Feiyu
// Copyright (C) 2026 ThingsPanel contributors
// SPDX-License-Identifier: GPL-3.0-only
// Modified 2026-12-27: port MiHomeHub Midea packet/frame/AC read support to Go;
// add strict length, device identity, padding and integrity checks. No control commands.
package midea

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5" // Required by the existing Midea V2 wire format.
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

const MaxPacket = 4096

// Public protocol constant from MiHomeHub; not a device/account credential.
const signSalt = "xhdiwjnchekd4d512chdjx5d8e4c394D2D7S"

var ErrPacket = errors.New("invalid Midea packet or integrity check")

func sign(data []byte) [16]byte {
	h := md5.New()
	h.Write(data)
	h.Write([]byte(signSalt))
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

func EncodeV2(id uint64, frame []byte) []byte {
	key := md5.Sum([]byte(signSalt))
	block, _ := aes.NewCipher(key[:])
	pad := aes.BlockSize - len(frame)%aes.BlockSize
	plain := make([]byte, len(frame)+pad)
	copy(plain, frame)
	for i := len(frame); i < len(plain); i++ {
		plain[i] = byte(pad)
	}
	p := make([]byte, 40+len(plain)+16)
	copy(p, []byte{0x5a, 0x5a, 1, 0x11})
	binary.LittleEndian.PutUint16(p[4:6], uint16(len(p)))
	p[6] = 0x20
	now := time.Now().UTC()
	copy(p[12:20], []byte{byte(now.Nanosecond() / 10000000), byte(now.Second()), byte(now.Minute()), byte(now.Hour()), byte(now.Day()), byte(now.Month()), byte(now.Year() % 100), byte(now.Year() / 100)})
	binary.LittleEndian.PutUint64(p[20:28], id)
	for i := 0; i < len(plain); i += aes.BlockSize {
		block.Encrypt(p[40+i:40+i+aes.BlockSize], plain[i:i+aes.BlockSize])
	}
	sig := sign(p[:len(p)-16])
	copy(p[len(p)-16:], sig[:])
	return p
}

func DecodeV2(p []byte, id uint64) ([]byte, error) {
	if len(p) < 72 || len(p) > MaxPacket || p[0] != 0x5a || p[1] != 0x5a || p[2] != 1 || p[3] != 0x11 || int(binary.LittleEndian.Uint16(p[4:6])) != len(p) || binary.LittleEndian.Uint64(p[20:28]) != id {
		return nil, ErrPacket
	}
	sig := sign(p[:len(p)-16])
	if subtle.ConstantTimeCompare(sig[:], p[len(p)-16:]) != 1 {
		return nil, ErrPacket
	}
	data := p[40 : len(p)-16]
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, ErrPacket
	}
	key := md5.Sum([]byte(signSalt))
	block, _ := aes.NewCipher(key[:])
	plain := make([]byte, len(data))
	for i := 0; i < len(data); i += aes.BlockSize {
		block.Decrypt(plain[i:i+aes.BlockSize], data[i:i+aes.BlockSize])
	}
	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > aes.BlockSize {
		return nil, ErrPacket
	}
	for _, b := range plain[len(plain)-pad:] {
		if b != byte(pad) {
			return nil, ErrPacket
		}
	}
	return plain[:len(plain)-pad], nil
}

// ReadPacket uses io.ReadFull, preserving TCP fragmentation and coalescing.
// Caller must set an overall connection deadline and close on cancellation.
func ReadPacket(r io.Reader, version int) ([]byte, error) {
	h := make([]byte, 6)
	if _, err := io.ReadFull(r, h); err != nil {
		return nil, err
	}
	var n int
	switch version {
	case 2:
		if h[0] != 0x5a || h[1] != 0x5a {
			return nil, ErrPacket
		}
		n = int(binary.LittleEndian.Uint16(h[4:6]))
		if n < 72 {
			return nil, ErrPacket
		}
	case 3:
		if h[0] != 0x83 || h[1] != 0x70 || h[4] != 0x20 {
			return nil, ErrPacket
		}
		n = int(binary.BigEndian.Uint16(h[2:4])) + 8
	default:
		return nil, ErrPacket
	}
	if n < 8 || n > MaxPacket {
		return nil, ErrPacket
	}
	p := make([]byte, n)
	copy(p, h)
	_, err := io.ReadFull(r, p[6:])
	return p, err
}

func HandshakeRequest(token []byte) []byte {
	p := make([]byte, 8+len(token))
	copy(p, []byte{0x83, 0x70, 0, 0, 0x20, 0, 0, 1})
	binary.BigEndian.PutUint16(p[2:4], uint16(len(token)))
	copy(p[8:], token)
	return p
}

func LocalKey(p, key []byte) ([]byte, error) {
	if len(p) != 72 || p[0] != 0x83 || p[1] != 0x70 || p[4] != 0x20 || p[5] != 1 || binary.BigEndian.Uint16(p[2:4]) != 64 || (len(key) != 16 && len(key) != 32) {
		return nil, ErrPacket
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrPacket
	}
	plain := make([]byte, 32)
	cipher.NewCBCDecrypter(block, make([]byte, 16)).CryptBlocks(plain, p[8:40])
	sig := sha256.Sum256(plain)
	if subtle.ConstantTimeCompare(sig[:], p[40:]) != 1 {
		return nil, ErrPacket
	}
	// MiHomeHub uses the common length (16 or 32) for the authorized cloud key.
	local := make([]byte, len(key))
	for i := range local {
		local[i] = plain[i] ^ key[i]
	}
	return local, nil
}

func EncodeV3(key []byte, seq uint16, data []byte, kind byte) ([]byte, error) {
	if len(data) > MaxPacket-80 || (kind != 3 && kind != 6) {
		return nil, ErrPacket
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrPacket
	}
	pad := (16 - (len(data)+2)%16) % 16
	plain := make([]byte, 2+len(data)+pad)
	binary.BigEndian.PutUint16(plain[:2], seq&0xfff)
	copy(plain[2:], data)
	if _, err = rand.Read(plain[2+len(data):]); err != nil {
		return nil, errors.New("Midea random padding unavailable")
	}
	p := make([]byte, 6+len(plain)+32)
	copy(p, []byte{0x83, 0x70, 0, 0, 0x20, byte(pad<<4) | kind})
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)-8))
	cipher.NewCBCEncrypter(block, make([]byte, 16)).CryptBlocks(p[6:len(p)-32], plain)
	h := sha256.New()
	h.Write(p[:6])
	h.Write(plain)
	copy(p[len(p)-32:], h.Sum(nil))
	return p, nil
}

func DecodeV3(p, key []byte) ([]byte, error) {
	if len(p) < 54 || len(p) > MaxPacket || p[0] != 0x83 || p[1] != 0x70 || p[4] != 0x20 || int(binary.BigEndian.Uint16(p[2:4]))+8 != len(p) || (p[5]&15 != 3 && p[5]&15 != 6) {
		return nil, ErrPacket
	}
	data := p[6 : len(p)-32]
	if len(data) == 0 || len(data)%16 != 0 {
		return nil, ErrPacket
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrPacket
	}
	plain := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, make([]byte, 16)).CryptBlocks(plain, data)
	h := sha256.New()
	h.Write(p[:6])
	h.Write(plain)
	if subtle.ConstantTimeCompare(h.Sum(nil), p[len(p)-32:]) != 1 {
		return nil, ErrPacket
	}
	end := len(plain) - int(p[5]>>4)
	if end < 2 {
		return nil, ErrPacket
	}
	return plain[2:end], nil
}

func crc8(data []byte) byte {
	var c byte
	for _, b := range data {
		c ^= b
		for j := 0; j < 8; j++ {
			if c&1 != 0 {
				c = (c >> 1) ^ 0x8c
			} else {
				c >>= 1
			}
		}
	}
	return c
}

func checksum(data []byte) byte {
	var sum byte
	for _, b := range data {
		sum += b
	}
	return -sum
}

// Frame is used by the simulator as well; the production driver only calls Query.
func Frame(body []byte, kind byte) []byte {
	f := make([]byte, 13+len(body))
	f[0] = 0xaa
	f[1] = byte(len(f) - 1)
	f[2] = 0xac
	f[9] = kind
	copy(f[10:], body)
	f[len(f)-3] = 1
	f[len(f)-2] = crc8(f[10 : len(f)-2])
	f[len(f)-1] = checksum(f[1 : len(f)-1])
	return f
}

func Query() []byte {
	body := make([]byte, 21)
	copy(body, []byte{0x41, 0x81, 0, 0xff, 3, 0xff, 0, 2})
	body[20] = 3
	return Frame(body, 3)
}

// ParseFrame retains the upstream checksum-only receive rule. A few firmware
// variants use different body CRC conventions; encrypted packet integrity and
// frame checksum, exact length, AC type, response type and body length are checked.
func ParseFrame(f []byte) (byte, []byte, error) {
	if len(f) < 14 || f[0] != 0xaa || int(f[1])+1 != len(f) || f[2] != 0xac || checksum(f[1:len(f)-1]) != f[len(f)-1] {
		return 0, nil, ErrPacket
	}
	// AC body is followed by a message ID, CRC8 and frame checksum.
	// Exclude all three so a message ID can never masquerade as a state field.
	return f[9], f[10 : len(f)-3], nil
}

func ParseState(f []byte) (map[string]any, error) {
	kind, p, err := ParseFrame(f)
	if err != nil || kind != 3 || len(p) < 20 || p[0] != 0xc0 {
		return nil, ErrPacket
	}
	target := float64(p[2]&15) + 16
	if alt := p[13] & 31; alt != 0 {
		target = float64(alt) + 12
	}
	if p[2]&16 != 0 {
		target += 0.5
	}
	flag := func(b byte, mask byte) int {
		if b&mask != 0 {
			return 1
		}
		return 0
	}
	out := map[string]any{
		"power": flag(p[1], 1), "mode": int(p[2] >> 5 & 7), "target_temperature": target,
		"fan_speed": int(p[3] & 127), "swing_mode": int(p[7] & 15),
		"eco": flag(p[9], 16), "turbo": flag(p[8], 32) | flag(p[10], 2),
		"sleep": flag(p[10], 1), "fahrenheit": flag(p[10], 4), "error_code": int(p[16]),
	}
	for _, s := range []struct {
		name         string
		raw, decimal byte
	}{{"indoor_temperature", p[11], p[15] & 15}, {"outdoor_temperature", p[12], p[15] >> 4}} {
		if s.raw == 255 {
			continue
		}
		t := float64(int(s.raw)-50) / 2
		d := float64(s.decimal) / 10
		if p[10]&4 == 0 && d > 0 {
			if t >= 0 {
				t = float64(int(t)) + d
			} else {
				t = float64(int(t)) - d
			}
		} else if d >= 0.5 {
			if t >= 0 {
				t = float64(int(t)) + 0.5
			} else {
				t = float64(int(t)) - 0.5
			}
		}
		out[s.name] = t
	}
	return out, nil
}
