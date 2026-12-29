package cryptojwt_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/sgaunet/jwt-cli/pkg/cryptojwt"
)

// writeExpiredCertificate writes a self-signed certificate for key that expired
// in 2001. An expired one makes the point that no validation happens: the
// certificate is only a container for the public key.
func writeExpiredCertificate(t *testing.T, key crypto.Signer) string {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "jwt-cli test"},
		NotBefore:    time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2001, time.January, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("Failed to create the certificate: %v", err)
	}
	return createTempFile(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestPublicKeyFromCertificate covers what the README promises for the RSA and
// ECDSA decoders: the public key file may be an X.509 certificate.
func TestPublicKeyFromCertificate(t *testing.T) {
	check := func(t *testing.T, key crypto.Signer, newEncoder func(string) cryptojwt.Encoder, newDecoder func(string) cryptojwt.Decoder) {
		t.Helper()
		token, err := newEncoder(writePKCS8Key(t, key)).Encode(validPayload)
		if err != nil {
			t.Fatalf("Failed to encode: %v", err)
		}
		claims, err := newDecoder(writeExpiredCertificate(t, key)).Decode(token)
		if err != nil {
			t.Fatalf("Expected the certificate to verify the token, got: %v", err)
		}
		if !strings.Contains(claims, "John Doe") {
			t.Errorf("Expected the claims back, got: %s", claims)
		}
	}

	t.Run("RS256", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("Failed to generate the key: %v", err)
		}
		check(t, key, cryptojwt.NewRS256Encoder, cryptojwt.NewRS256DecoderWithPublicKeyFile)
	})

	for _, alg := range esAlgorithms() {
		t.Run(alg.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(alg.curve, rand.Reader)
			if err != nil {
				t.Fatalf("Failed to generate the key: %v", err)
			}
			check(t, key, alg.newEncoder, alg.newPublicDecoder)
		})
	}
}
