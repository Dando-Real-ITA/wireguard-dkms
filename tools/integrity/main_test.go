package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"strings"
	"testing"
)

func TestIdentify(t *testing.T) {
	blocks = nil
	var streams [3]cipher.Stream
	for i := range streams {
		k := sha256.Sum256([]byte{1, 2, byte(i), 0})
		b, _ := aes.NewCipher(k[:16])
		blocks = append(blocks, b)
		streams[i] = cipher.NewCTR(b, make([]byte, 16))
	}
	data := make([]byte, 4096)
	streams[2].XORKeyStream(data, make([]byte, 4096))
	// Bytes 1003.. of stream 2 delivered as a misaligned run.
	got := append([]byte{0xaa, 0xbb, 0xcc}, data[1003:1100]...)
	if r := identify(got, 20); r != "stream 2 offset 1020" {
		t.Fatalf("identify = %q", r)
	}
	if r := identify(make([]byte, 64), 5); !strings.HasPrefix(r, "unidentified") {
		t.Fatalf("zeros identified as %q", r)
	}
}
