package paseto_test

import (
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgaunet/jwt-cli/pkg/paseto"
)

// keyFileLoader is one constructor that reads a key file.
type keyFileLoader struct {
	name string
	role string // "private" or "public", as the error messages name it
	load func(path string) error
}

// keyFileLoaders lists every constructor that reads a key file.
func keyFileLoaders() []keyFileLoader {
	return []keyFileLoader{
		{"V4 private key", "private", func(p string) error { _, err := paseto.NewPublicV4EncoderFromPrivateKey(p); return err }},
		{"V4 public key", "public", func(p string) error { _, err := paseto.NewPublicV4DecoderFromPublicKey(p); return err }},
		{"V3 private key", "private", func(p string) error { _, err := paseto.NewPublicV3EncoderFromPrivateKey(p); return err }},
		{"V3 public key", "public", func(p string) error { _, err := paseto.NewPublicV3DecoderFromPublicKey(p); return err }},
		{"V2 private key", "private", func(p string) error { _, err := paseto.NewPublicV2EncoderFromPrivateKey(p); return err }},
		{"V2 public key", "public", func(p string) error { _, err := paseto.NewPublicV2DecoderFromPublicKey(p); return err }},
	}
}

// TestMissingKeyFileIsAnInvalidKey pins the behaviour shared with cryptojwt: a
// key file that cannot be read is an ErrInvalidKey, in the same words, and the
// cause stays matchable.
func TestMissingKeyFileIsAnInvalidKey(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none.pem")

	for _, loader := range keyFileLoaders() {
		t.Run(loader.name, func(t *testing.T) {
			err := loader.load(missing)
			if !errors.Is(err, paseto.ErrInvalidKey) {
				t.Errorf("Expected ErrInvalidKey, got: %v", err)
			}
			if !errors.Is(err, os.ErrNotExist) {
				t.Errorf("Expected os.ErrNotExist to stay matchable, got: %v", err)
			}
			if want := "invalid key: error reading " + loader.role + " key file: "; err != nil && !strings.HasPrefix(err.Error(), want) {
				t.Errorf("Expected the message to start with %q, got: %v", want, err)
			}
		})
	}
}

// TestEncryptedKeyIsNamedAsSuch covers a password-protected private key, which
// x509 would report as a corrupt ASN.1 structure. The payload need not be real
// ciphertext: the check reads the block type and headers only.
func TestEncryptedKeyIsNamedAsSuch(t *testing.T) {
	legacy := map[string]string{
		"Proc-Type": "4,ENCRYPTED",
		"DEK-Info":  "AES-256-CBC,0123456789ABCDEF0123456789ABCDEF",
	}
	blocks := []struct {
		name    string
		block   *pem.Block
		command string // the command the error should suggest
	}{
		{"PKCS#8", &pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("x")}, "openssl pkey -in"},
		{"legacy EC", &pem.Block{Type: "EC PRIVATE KEY", Headers: legacy, Bytes: []byte("x")}, "openssl ec -in"},
	}

	for _, loader := range keyFileLoaders() {
		if loader.role != "private" {
			continue
		}
		for _, b := range blocks {
			t.Run(loader.name+" "+b.name, func(t *testing.T) {
				err := loader.load(writeRaw(t, "encrypted.pem", pem.EncodeToMemory(b.block)))
				if !errors.Is(err, paseto.ErrInvalidKey) {
					t.Fatalf("Expected ErrInvalidKey, got: %v", err)
				}
				for _, want := range []string{"password-protected", b.command} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("Expected the error to contain %q, got: %v", want, err)
					}
				}
			})
		}
	}
}
