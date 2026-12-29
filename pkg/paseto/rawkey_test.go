package paseto_test

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"strings"
	"testing"

	"github.com/sgaunet/jwt-cli/pkg/paseto"
)

// TestPublicV3RawKeysRoundTrip pins the raw key form the README documents, so
// the validation below cannot start rejecting real keys.
func TestPublicV3RawKeysRoundTrip(t *testing.T) {
	key := p384Key(t)
	rawPrivate, err := key.Bytes()
	if err != nil {
		t.Fatalf("Failed to export the private key: %v", err)
	}
	// Compress the 0x04 || X || Y form: the prefix carries the parity of Y.
	uncompressed, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("Failed to export the public key: %v", err)
	}
	rawPublic := append([]byte{0x02 | uncompressed[len(uncompressed)-1]&1}, uncompressed[1:49]...)

	encoder, err := paseto.NewPublicV3EncoderFromPrivateKey(writeRaw(t, "private.raw", rawPrivate))
	if err != nil {
		t.Fatalf("Expected a raw private key to load, got: %v", err)
	}
	token, err := encoder.Encode(`{"name":"John Doe"}`)
	if err != nil {
		t.Fatalf("Failed to encode: %v", err)
	}

	decoder, err := paseto.NewPublicV3DecoderFromPublicKey(writeRaw(t, "public.raw", rawPublic))
	if err != nil {
		t.Fatalf("Expected a raw public key to load, got: %v", err)
	}
	decoded, err := decoder.Decode(token)
	if err != nil {
		t.Fatalf("Failed to decode: %v", err)
	}
	if !strings.Contains(decoded, "John Doe") {
		t.Errorf("Expected the claims to survive, got: %s", decoded)
	}
}

// TestPublicV3InvalidRawPrivateKeyIsRejected covers raw input of the right
// length that is not a P-384 scalar.
//
// go-paseto checks the length only and hands the bytes to crypto/ecdsa, which
// panics on a scalar outside [1, N-1]. The CLI then died with a stack trace and
// exit code 2 instead of reporting an invalid key.
func TestPublicV3InvalidRawPrivateKeyIsRejected(t *testing.T) {
	const scalarSize = 48

	tests := []struct {
		name string
		raw  []byte
	}{
		{"zero scalar", make([]byte, scalarSize)},
		{"scalar equal to the group order", elliptic.P384().Params().N.Bytes()},
		{"scalar above the group order", bytes.Repeat([]byte{0xff}, scalarSize)},
		{"one byte short", bytes.Repeat([]byte{0x01}, scalarSize-1)},
		{"one byte long", bytes.Repeat([]byte{0x01}, scalarSize+1)},
		{"empty file", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := paseto.NewPublicV3EncoderFromPrivateKey(writeRaw(t, "private.raw", tt.raw))
			if !errors.Is(err, paseto.ErrInvalidKey) {
				t.Errorf("Expected ErrInvalidKey, got: %v", err)
			}
		})
	}
}

// TestPublicV3InvalidRawPublicKeyIsRejected covers raw input of the right length
// that is not a compressed P-384 point.
//
// go-paseto ignores the nil point such input decodes to and reports success, so
// the failure surfaced later as a nil dereference while verifying a token. Any
// 49-byte file, a text file included, was enough.
func TestPublicV3InvalidRawPublicKeyIsRejected(t *testing.T) {
	const pointSize = 49

	offCurve := bytes.Repeat([]byte{0xff}, pointSize)
	offCurve[0] = 0x02

	tests := []struct {
		name string
		raw  []byte
	}{
		{"text of the right length", bytes.Repeat([]byte("a"), pointSize)},
		{"all zero", make([]byte, pointSize)},
		{"compressed prefix, coordinate out of range", offCurve},
		{"one byte short", bytes.Repeat([]byte{0x02}, pointSize-1)},
		{"one byte long", bytes.Repeat([]byte{0x02}, pointSize+1)},
		{"empty file", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := paseto.NewPublicV3DecoderFromPublicKey(writeRaw(t, "public.raw", tt.raw))
			if !errors.Is(err, paseto.ErrInvalidKey) {
				t.Errorf("Expected ErrInvalidKey, got: %v", err)
			}
		})
	}
}
