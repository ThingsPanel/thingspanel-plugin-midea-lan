// Copyright (C) 2026 ThingsPanel contributors
// SPDX-License-Identifier: Apache-2.0
package midea

// The frame checksum covers the length, AC header, body, sequence and CRC.
func checksum(b []byte) byte {
	var value byte
	for _, v := range b {
		value -= v
	}
	return value
}

func crc8(b []byte) byte {
	var value byte
	for _, v := range b {
		value ^= v
		for range 8 {
			if value&1 == 0 {
				value >>= 1
			} else {
				value = value>>1 ^ 0x8c
			}
		}
	}
	return value
}

func Query() []byte {
	request := make([]byte, 21)
	copy(request, []byte{0x41, 0x81, 0, 0xff, 3, 0xff, 0, 2})
	request[20] = 3
	return Frame(request, 3)
}

func Frame(body []byte, kind byte) []byte {
	if len(body) == 0 || len(body) > 243 {
		return nil
	}
	b := make([]byte, 13+len(body))
	b[0], b[1], b[2], b[9] = 0xaa, byte(len(b)-1), 0xac, kind
	copy(b[10:], body)
	tail := len(b) - 3
	b[tail] = 1
	b[tail+1] = crc8(b[10 : tail+1])
	b[tail+2] = checksum(b[1 : tail+2])
	return b
}

func ParseFrame(b []byte) (byte, []byte, error) {
	if len(b) < 14 || b[0] != 0xaa || int(b[1])+1 != len(b) || b[2] != 0xac || checksum(b[1:]) != 0 {
		return 0, nil, invalid
	}
	return b[9], b[10 : len(b)-3], nil
}

func sensor(raw, tenths byte, fahrenheit bool) float64 {
	scaled := int(raw) - 50
	if tenths == 0 || fahrenheit {
		return float64(scaled) / 2
	}
	d := int(tenths)
	if scaled < 0 {
		d = -d
	}
	return float64(scaled/2*10+d) / 10
}

func ParseState(b []byte) (map[string]any, error) {
	kind, body, err := ParseFrame(b)
	if err != nil || kind != 3 || len(body) < 20 || body[0] != 0xc0 {
		return nil, invalid
	}
	setpoint := int(body[2]&15) + 16
	if extension := body[13] & 31; extension != 0 {
		setpoint = int(extension) + 12
	}
	target := float64(setpoint) + float64(body[2]>>4&1)/2
	fahrenheit := body[10] >> 2 & 1
	measurements := map[string]any{
		"power": int(body[1] & 1), "mode": int(body[2] >> 5), "target_temperature": target,
		"fan_speed": int(body[3] & 127), "swing_mode": int(body[7] & 15),
		"eco": int(body[9] >> 4 & 1), "turbo": int((body[8]>>5 | body[10]>>1) & 1), "sleep": int(body[10] & 1),
		"fahrenheit": int(fahrenheit), "error_code": int(body[16]),
	}
	if body[11] != 255 {
		measurements["indoor_temperature"] = sensor(body[11], body[15]&15, fahrenheit == 1)
	}
	if body[12] != 255 {
		measurements["outdoor_temperature"] = sensor(body[12], body[15]>>4, fahrenheit == 1)
	}
	return measurements, nil
}
