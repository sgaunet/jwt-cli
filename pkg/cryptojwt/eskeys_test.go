package cryptojwt_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sgaunet/jwt-cli/pkg/cryptojwt"
)

// esAlgorithm bundles the constructors of one ECDSA algorithm.
type esAlgorithm struct {
	name              string
	curve             elliptic.Curve
	newEncoder        func(string) cryptojwt.Encoder
	newPrivateDecoder func(string) cryptojwt.Decoder
	newPublicDecoder  func(string) cryptojwt.Decoder
}

func esAlgorithms() []esAlgorithm {
	return []esAlgorithm{
		{
			"ES256", elliptic.P256(), cryptojwt.NewES256Encoder,
			cryptojwt.NewES256DecoderWithPrivateKeyFile, cryptojwt.NewES256DecoderWithPublicKeyFile,
		},
		{
			"ES384", elliptic.P384(), cryptojwt.NewES384Encoder,
			cryptojwt.NewES384DecoderWithPrivateKeyFile, cryptojwt.NewES384DecoderWithPublicKeyFile,
		},
		{
			"ES512", elliptic.P521(), cryptojwt.NewES512Encoder,
			cryptojwt.NewES512DecoderWithPrivateKeyFile, cryptojwt.NewES512DecoderWithPublicKeyFile,
		},
	}
}

// writePKCS8Key writes key as a PKCS#8 "PRIVATE KEY" block, which is what
// "openssl genpkey" and "openssl pkey" produce.
func writePKCS8Key(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("Failed to marshal the key: %v", err)
	}
	return createTempFile(t, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// TestECDSAPKCS8PrivateKey covers the encoding the ES loader used to refuse.
//
// It broke the tool's own advice: a password-protected PKCS#8 key is reported
// with "Decrypt it first, e.g. openssl pkey ...", whose output is a plain PKCS#8
// key, which was then rejected as the wrong type.
func TestECDSAPKCS8PrivateKey(t *testing.T) {
	for _, alg := range esAlgorithms() {
		t.Run(alg.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(alg.curve, rand.Reader)
			if err != nil {
				t.Fatalf("Failed to generate the key: %v", err)
			}
			keyPath := writePKCS8Key(t, key)

			token, err := alg.newEncoder(keyPath).Encode(validPayload)
			if err != nil {
				t.Fatalf("Expected a PKCS#8 key to sign, got: %v", err)
			}
			decoded, err := alg.newPrivateDecoder(keyPath).Decode(token)
			if err != nil {
				t.Fatalf("Expected a PKCS#8 key to verify, got: %v", err)
			}
			if !strings.Contains(decoded, "John Doe") {
				t.Errorf("Expected the claims to survive, got: %s", decoded)
			}
		})
	}
}

// TestECDSARejectsPKCS8KeyOfAnotherFamily pins what the block type can no longer
// tell: a PKCS#8 block names no algorithm, so the parsed key has to be checked.
func TestECDSARejectsPKCS8KeyOfAnotherFamily(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate the key: %v", err)
	}

	_, err = cryptojwt.NewES256Encoder(writePKCS8Key(t, key)).Encode(validPayload)
	if !errors.Is(err, cryptojwt.ErrInvalidKey) {
		t.Fatalf("Expected ErrInvalidKey, got: %v", err)
	}
	if !strings.Contains(err.Error(), "wrong type of key") {
		t.Errorf("Expected the key type to be named as the problem, got: %v", err)
	}
}

// signWithAnyCurve builds a correctly signed token whose header names method but
// whose key may be on another curve, as long as that curve is no larger.
// golang-jwt refuses to sign such a token, so it has to be assembled by hand.
func signWithAnyCurve(t *testing.T, method *jwt.SigningMethodECDSA, key *ecdsa.PrivateKey) string {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	signingInput := encode([]byte(`{"alg":"`+method.Alg()+`","typ":"JWT"}`)) + "." + encode([]byte(validPayload))
	hasher := method.Hash.New()
	hasher.Write([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, hasher.Sum(nil))
	if err != nil {
		t.Fatalf("Failed to sign: %v", err)
	}
	signature := make([]byte, 2*method.KeySize)
	r.FillBytes(signature[:method.KeySize])
	s.FillBytes(signature[method.KeySize:])
	return signingInput + "." + encode(signature)
}

// writeECDSAKeyPair writes an existing key as SEC 1 and PKIX PEM files.
func writeECDSAKeyPair(t *testing.T, key *ecdsa.PrivateKey) (privateKeyPath, publicKeyPath string) {
	t.Helper()
	privateDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("Failed to marshal the private key: %v", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("Failed to marshal the public key: %v", err)
	}
	return createTempFile(t, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateDER})),
		createTempFile(t, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
}

// TestES256DecoderRejectsWeakerCurve is the security-relevant half of the curve
// check. golang-jwt compares the curve when signing but not when verifying, so a
// token signed with a P-224 key was accepted as ES256.
func TestES256DecoderRejectsWeakerCurve(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate the key: %v", err)
	}
	privateKeyPath, publicKeyPath := writeECDSAKeyPair(t, key)
	token := signWithAnyCurve(t, jwt.SigningMethodES256, key)

	decoders := map[string]cryptojwt.Decoder{
		"private key": cryptojwt.NewES256DecoderWithPrivateKeyFile(privateKeyPath),
		"public key":  cryptojwt.NewES256DecoderWithPublicKeyFile(publicKeyPath),
	}
	for name, decoder := range decoders {
		t.Run(name, func(t *testing.T) {
			claims, err := decoder.Decode(token)
			if err == nil {
				t.Fatalf("Expected a P-224 key to be refused, got claims: %s", claims)
			}
			if !errors.Is(err, cryptojwt.ErrInvalidKey) {
				t.Errorf("Expected ErrInvalidKey, got: %v", err)
			}
		})
	}
}

// TestECDSAWrongCurveIsReportedAsKeyProblem covers every algorithm against every
// curve that is not its own. The key is at fault, not the token, and the error
// has to say so: decoding used to answer "invalid token: ... verification error".
func TestECDSAWrongCurveIsReportedAsKeyProblem(t *testing.T) {
	curves := []elliptic.Curve{elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521()}

	for _, alg := range esAlgorithms() {
		ownKey, _ := generateECDSAKeyPair(t, alg.curve)
		token, err := alg.newEncoder(ownKey).Encode(validPayload)
		if err != nil {
			t.Fatalf("Failed to encode with %s: %v", alg.name, err)
		}

		for _, curve := range curves {
			if curve == alg.curve {
				continue
			}
			privateKeyPath, publicKeyPath := generateECDSAKeyPair(t, curve)

			calls := map[string]func() error{
				"encode": func() error {
					_, err := alg.newEncoder(privateKeyPath).Encode(validPayload)
					return err
				},
				"decode with private key": func() error {
					_, err := alg.newPrivateDecoder(privateKeyPath).Decode(token)
					return err
				},
				"decode with public key": func() error {
					_, err := alg.newPublicDecoder(publicKeyPath).Decode(token)
					return err
				},
			}
			for name, call := range calls {
				t.Run(alg.name+" "+name+" "+curve.Params().Name, func(t *testing.T) {
					err := call()
					if !errors.Is(err, cryptojwt.ErrInvalidKey) {
						t.Fatalf("Expected ErrInvalidKey, got: %v", err)
					}
					if errors.Is(err, cryptojwt.ErrInvalidToken) {
						t.Errorf("Expected the token not to be blamed, got: %v", err)
					}
					for _, want := range []string{alg.name, alg.curve.Params().Name, curve.Params().Name} {
						if !strings.Contains(err.Error(), want) {
							t.Errorf("Expected the error to name %s, got: %v", want, err)
						}
					}
				})
			}
		}
	}
}
