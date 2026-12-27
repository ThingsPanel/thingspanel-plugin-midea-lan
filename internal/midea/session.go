// Copyright (C) 2026 ThingsPanel contributors
// SPDX-License-Identifier: Apache-2.0
package midea

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
)

func HandshakeRequest(token []byte) []byte {
	if len(token) != 32 {
		return nil
	}
	return append([]byte{0x83, 0x70, 0, 32, 0x20, 0, 0, 1}, token...)
}

func LocalKey(reply, key []byte) ([]byte, error) {
	n, err := packetSize(reply, 3)
	if err != nil || n != len(reply) || reply[5] != 1 || len(key) != 16 && len(key) != 32 {
		return nil, invalid
	}
	block, _ := aes.NewCipher(key)
	var nonce [32]byte
	defer clear(nonce[:])
	cipher.NewCBCDecrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(nonce[:], reply[8:40])
	sum := sha256.Sum256(nonce[:])
	if subtle.ConstantTimeCompare(reply[40:], sum[:]) != 1 {
		return nil, invalid
	}
	session := make([]byte, len(key))
	for i := range key {
		session[i] = key[i] ^ nonce[i]
	}
	return session, nil
}

func signature(header, plaintext []byte) []byte {
	h := sha256.New()
	h.Write(header)
	h.Write(plaintext)
	return h.Sum(nil)
}

func EncodeV3(session []byte, seq uint16, data []byte, kind byte) ([]byte, error) {
	if len(session) != 16 && len(session) != 32 || kind != 3 && kind != 6 || len(data) > packetLimit {
		return nil, invalid
	}
	pad := (-(len(data) + 2)) & 15
	size := len(data) + 40 + pad
	if size > packetLimit {
		return nil, invalid
	}
	wire := make([]byte, size)
	copy(wire, []byte{0x83, 0x70, 0, 0, 0x20, byte(pad<<4) | kind})
	binary.BigEndian.PutUint16(wire[2:], uint16(size-8))
	plain := wire[6 : size-32]
	binary.BigEndian.PutUint16(plain, seq)
	copy(plain[2:], data)
	if _, err := rand.Read(plain[len(plain)-pad:]); err != nil {
		return nil, err
	}
	copy(wire[size-32:], signature(wire[:6], plain))
	block, _ := aes.NewCipher(session)
	cipher.NewCBCEncrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(plain, plain)
	return wire, nil
}

func DecodeV3(wire, session []byte) ([]byte, error) {
	n, err := packetSize(wire, 3)
	if err != nil || n != len(wire) || len(session) != 16 && len(session) != 32 {
		return nil, invalid
	}
	kind := wire[5] & 15
	if kind != 3 && kind != 6 {
		return nil, invalid
	}
	plain := make([]byte, n-38)
	block, _ := aes.NewCipher(session)
	cipher.NewCBCDecrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(plain, wire[6:n-32])
	end := len(plain) - int(wire[5]>>4)
	if end < 2 || subtle.ConstantTimeCompare(signature(wire[:6], plain), wire[n-32:]) != 1 {
		return nil, invalid
	}
	return plain[2:end], nil
}
