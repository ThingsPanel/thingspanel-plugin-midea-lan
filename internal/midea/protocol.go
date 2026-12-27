// Copyright (C) 2026 ThingsPanel contributors
// SPDX-License-Identifier: Apache-2.0
package midea

import (
	"bytes"
	"crypto/aes"
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

// The fixed V2 protocol constant is public. V3 always requires separate device credentials.
const v2Salt = "xhdiwjnchekd4d512chdjx5d8e4c394D2D7S"
const packetLimit = 4096

var invalid = errors.New("invalid Midea LAN packet")

func packetSize(header []byte, version int) (int, error) {
	if len(header) < 6 {
		return 0, invalid
	}
	var size int
	switch version {
	case 2:
		if header[0] != 0x5a || header[1] != 0x5a || header[2] != 1 || header[3] != 0x11 {
			return 0, invalid
		}
		size = int(binary.LittleEndian.Uint16(header[4:6]))
		if size < 72 || (size-56)%aes.BlockSize != 0 {
			return 0, invalid
		}
	case 3:
		if header[0] != 0x83 || header[1] != 0x70 || header[4] != 0x20 {
			return 0, invalid
		}
		size = 8 + int(binary.BigEndian.Uint16(header[2:4]))
		switch header[5] & 15 {
		case 0:
			if size != 40 || header[5] != 0 {
				return 0, invalid
			}
		case 1:
			if size != 72 || header[5] != 1 {
				return 0, invalid
			}
		case 3, 6:
			if size < 54 || (size-38)%aes.BlockSize != 0 {
				return 0, invalid
			}
		default:
			return 0, invalid
		}
	default:
		return 0, invalid
	}
	if size > packetLimit {
		return 0, invalid
	}
	return size, nil
}

// A TCP read may split a record or combine several consecutive reports.
func ReadPacket(reader io.Reader, version int) ([]byte, error) {
	var header [6]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	n, err := packetSize(header[:], version)
	if err != nil {
		return nil, err
	}
	packet := make([]byte, n)
	copy(packet, header[:])
	if _, err := io.ReadFull(reader, packet[6:]); err != nil {
		return nil, err
	}
	return packet, nil
}

func v2Signature(b []byte) []byte {
	hash := md5.New()
	hash.Write(b)
	io.WriteString(hash, v2Salt)
	return hash.Sum(nil)
}

func EncodeV2(id uint64, command []byte) []byte {
	pad := aes.BlockSize - len(command)%aes.BlockSize
	if len(command) == 0 || len(command)+pad+56 > packetLimit || id == 0 || id >= 1<<48 {
		return nil
	}
	wire := make([]byte, 56+len(command)+pad)
	copy(wire, []byte{0x5a, 0x5a, 1, 0x11, 0, 0, 0x20, 0})
	binary.LittleEndian.PutUint16(wire[4:], uint16(len(wire)))
	t := time.Now().UTC()
	copy(wire[12:], []byte{byte(t.Nanosecond() / 10000000), byte(t.Second()), byte(t.Minute()), byte(t.Hour()), byte(t.Day()), byte(t.Month()), byte(t.Year() % 100), byte(t.Year() / 100)})
	binary.LittleEndian.PutUint64(wire[20:], id)
	text := wire[40 : len(wire)-16]
	copy(text, command)
	copy(text[len(command):], bytes.Repeat([]byte{byte(pad)}, pad))
	key := md5.Sum([]byte(v2Salt))
	block, _ := aes.NewCipher(key[:])
	for len(text) > 0 {
		block.Encrypt(text, text)
		text = text[aes.BlockSize:]
	}
	end := len(wire) - 16
	copy(wire[end:], v2Signature(wire[:end]))
	return wire
}

func DecodeV2(wire []byte, id uint64) ([]byte, error) {
	n, err := packetSize(wire, 2)
	if err != nil || n != len(wire) || id == 0 || id >= 1<<48 || binary.LittleEndian.Uint64(wire[20:]) != id {
		return nil, invalid
	}
	end := n - 16
	if subtle.ConstantTimeCompare(v2Signature(wire[:end]), wire[end:]) != 1 {
		return nil, invalid
	}
	key := md5.Sum([]byte(v2Salt))
	block, _ := aes.NewCipher(key[:])
	text := make([]byte, end-40)
	for pos := range len(text) / aes.BlockSize {
		off := pos * aes.BlockSize
		block.Decrypt(text[off:], wire[40+off:])
	}
	pad := int(text[len(text)-1])
	if pad < 1 || pad > aes.BlockSize || pad >= len(text) || !bytes.Equal(text[len(text)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, invalid
	}
	return text[:len(text)-pad], nil
}
