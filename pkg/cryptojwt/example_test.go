package cryptojwt_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/sgaunet/jwt-cli/pkg/cryptojwt"
)

// One shared secret signs and verifies. HS256 needs at least 32 bytes.
func Example_hmac() {
	secret := []byte("my-32-byte-secret-key-for-hs256!")

	token, err := cryptojwt.NewHS256Encoder(secret).Encode(`{"user":"alice","role":"admin"}`)
	if err != nil {
		log.Fatal(err)
	}

	claims, err := cryptojwt.NewHS256Decoder(secret).Decode(token)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(claims)
	// Output:
	// {
	//   "role": "admin",
	//   "user": "alice"
	// }
}

// The private key signs and the public key verifies. Both are PEM files, such
// as those "jwt-cli genkeys rs256" produces.
func Example_rsa() {
	privateKeyFile, publicKeyFile, cleanup := exampleRSAKeyFiles()
	defer cleanup()

	token, err := cryptojwt.NewRS256Encoder(privateKeyFile).Encode(`{"user":"bob"}`)
	if err != nil {
		log.Fatal(err)
	}

	claims, err := cryptojwt.NewRS256DecoderWithPublicKeyFile(publicKeyFile).Decode(token)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(claims)
	// Output:
	// {
	//   "user": "bob"
	// }
}

// ECDSA works like RSA, with keys on the curve the algorithm names: P-256 for
// ES256, P-384 for ES384 and P-521 for ES512.
func Example_ecdsa() {
	privateKeyFile, publicKeyFile, cleanup := exampleECDSAKeyFiles()
	defer cleanup()

	token, err := cryptojwt.NewES256Encoder(privateKeyFile).Encode(`{"user":"charlie"}`)
	if err != nil {
		log.Fatal(err)
	}

	claims, err := cryptojwt.NewES256DecoderWithPublicKeyFile(publicKeyFile).Decode(token)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(claims)
	// Output:
	// {
	//   "user": "charlie"
	// }
}

// Expiry is only enforced when ValidateClaims is set. ErrClaimsNotValid tells an
// expired token from one whose signature is wrong.
func ExampleValidationOptions() {
	secret := []byte("my-32-byte-secret-key-for-hs256!")

	token, err := cryptojwt.NewHS256Encoder(secret).Encode(`{"user":"alice","exp":946684800}`)
	if err != nil {
		log.Fatal(err)
	}

	_, err = cryptojwt.NewHS256Decoder(secret).Decode(token)
	fmt.Println("without validation:", err)

	decoder := cryptojwt.NewHS256DecoderWithValidation(secret, false,
		cryptojwt.ValidationOptions{ValidateClaims: true})
	_, err = decoder.Decode(token)
	fmt.Println("with validation:", errors.Is(err, cryptojwt.ErrClaimsNotValid))
	// Output:
	// without validation: <nil>
	// with validation: true
}

func exampleRSAKeyFiles() (string, string, func()) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	return writeExampleKeyFiles(key)
}

func exampleECDSAKeyFiles() (string, string, func()) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	return writeExampleKeyFiles(key)
}

// writeExampleKeyFiles writes a key pair to a temporary directory, which the
// returned function removes. Examples have no testing.T to do it for them.
func writeExampleKeyFiles(key crypto.Signer) (string, string, func()) {
	dir, err := os.MkdirTemp("", "cryptojwt-example")
	if err != nil {
		log.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		log.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		log.Fatal(err)
	}

	write := func(name, blockType string, der []byte) string {
		path := filepath.Join(dir, name)
		data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
		if err := os.WriteFile(path, data, 0o600); err != nil {
			log.Fatal(err)
		}
		return path
	}
	return write("private.pem", "PRIVATE KEY", private),
		write("public.pem", "PUBLIC KEY", public),
		func() { _ = os.RemoveAll(dir) }
}
