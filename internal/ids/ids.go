package ids

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

func Content(prefix string, fields ...string) string {
	h := sha256.New()
	for _, field := range fields {
		h.Write([]byte(strings.TrimSpace(field)))
		h.Write([]byte{0})
	}
	return prefix + ":sha256:" + hex.EncodeToString(h.Sum(nil))
}

func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
