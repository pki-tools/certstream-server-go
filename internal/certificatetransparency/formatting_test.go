package certificatetransparency

import (
	"bytes"
	"crypto/sha1" //nolint:gosec
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"math/rand"
	"strings"
	"testing"
)

// The reference implementations below are the formatting functions exactly as
// they were before being rewritten for speed. The streamed output must not
// change, so the new versions are checked against these for every input.

func refCalculateHash(data []byte, certHasher hash.Hash) string {
	_, _ = certHasher.Write(data)

	certHash := fmt.Sprintf("%02x", certHasher.Sum(nil))
	certHash = strings.ToUpper(certHash)

	var result bytes.Buffer

	for i := 0; i < len(certHash); i++ {
		if i%2 == 0 && i > 0 {
			result.WriteByte(':')
		}

		result.WriteByte(certHash[i])
	}

	return result.String()
}

func refFormatKeyID(keyID []byte) string {
	tmp := hex.EncodeToString(keyID)

	var digest string
	for i := 0; i < len(tmp); i += 2 {
		digest = digest + ":" + tmp[i:i+2]
	}

	digest = strings.TrimLeft(digest, ":")

	return fmt.Sprintf("keyid:%s", digest)
}

func refFormatKeyIDShort(keyID []byte) string {
	return strings.ToLower(hex.EncodeToString(keyID))
}

// formattingInputs covers the edges - empty, one byte, every byte value - and
// a spread of random lengths, including the 20- and 32-byte key IDs and the
// certificate-sized inputs the hashes see.
func formattingInputs() [][]byte {
	rng := rand.New(rand.NewSource(42))

	inputs := [][]byte{nil, {}, {0x00}, {0xff}, {0x0a, 0xf0}}

	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}

	inputs = append(inputs, all)

	for i := 0; i < 3000; i++ {
		b := make([]byte, rng.Intn(2048))
		rng.Read(b)
		inputs = append(inputs, b)
	}

	for _, n := range []int{20, 32} {
		for i := 0; i < 500; i++ {
			b := make([]byte, n)
			rng.Read(b)
			inputs = append(inputs, b)
		}
	}

	return inputs
}

func TestFingerprintFormattingUnchanged(t *testing.T) {
	for _, in := range formattingInputs() {
		if got, want := calculateSHA1(in), refCalculateHash(in, sha1.New()); got != want { //nolint:gosec
			t.Fatalf("SHA-1 of %d bytes: %q, want %q", len(in), got, want)
		}

		if got, want := calculateSHA256(in), refCalculateHash(in, sha256.New()); got != want {
			t.Fatalf("SHA-256 of %d bytes: %q, want %q", len(in), got, want)
		}
	}
}

func TestKeyIDFormattingUnchanged(t *testing.T) {
	for _, in := range formattingInputs() {
		// Key IDs are short; the quadratic reference makes long inputs slow.
		if len(in) > 64 {
			in = in[:64]
		}

		if got, want := *formatKeyID(in), refFormatKeyID(in); got != want {
			t.Fatalf("formatKeyID(%x) = %q, want %q", in, got, want)
		}

		if got, want := *formatKeyIDShort(in), refFormatKeyIDShort(in); got != want {
			t.Fatalf("formatKeyIDShort(%x) = %q, want %q", in, got, want)
		}
	}
}

// BenchmarkFormatting compares the reference and current implementations.
func BenchmarkFormatting(b *testing.B) {
	cert := bytes.Repeat([]byte{0x30, 0x82, 0x05, 0x13}, 300)
	keyID := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}

	b.Run("fingerprints/before", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = refCalculateHash(cert, sha1.New()) //nolint:gosec
			_ = refCalculateHash(cert, sha256.New())
		}
	})
	b.Run("fingerprints/after", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = calculateSHA1(cert)
			_ = calculateSHA256(cert)
		}
	})
	b.Run("keyid/before", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = refFormatKeyID(keyID)
		}
	})
	b.Run("keyid/after", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = formatKeyID(keyID)
		}
	})
}
