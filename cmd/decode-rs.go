package cmd

import (
	"github.com/sgaunet/jwt-cli/pkg/cryptojwt"
)

var decodeRS256Cmd = createAsymmetricDecodeCommand(
	rsKeyVocab,
	"rs256",
	"Decode JWT token using RS256 (RSA-SHA256) algorithm",
	`Decode and verify a JWT token signed with RS256.

RS256 uses RSA signature with SHA-256 hash for verification.

Key Requirements:
  - Public or private key in PEM format
  - Key must match the one used for encoding
  - Minimum 2048-bit RSA key, enforced unless --allow-weak-key is passed`,
	`  # Decode with public key (recommended)
  jwt-cli decode rs256 --token "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..." --public-key RS256-public.pem

  # Decode with private key
  jwt-cli decode rs256 --token "$TOKEN" --private-key RS256-private.pem

  # Decode with claims validation
  jwt-cli decode rs256 --token "$TOKEN" --public-key RS256-public.pem --validate-claims

  # Decode and extract specific field
  jwt-cli decode rs256 --token "$TOKEN" --public-key RS256-public.pem | jq -r '.user'`,
	cryptojwt.NewRS256DecoderWithPublicKeyFileAndOptions,
	cryptojwt.NewRS256DecoderWithPrivateKeyFileAndOptions,
)

var decodeRS384Cmd = createAsymmetricDecodeCommand(
	rsKeyVocab,
	"rs384",
	"Decode JWT token using RS384 (RSA-SHA384) algorithm",
	`Decode and verify a JWT token signed with RS384.

RS384 uses RSA signature with SHA-384 hash for verification.

Key Requirements:
  - Public or private key in PEM format
  - Key must match the one used for encoding
  - Minimum 2048-bit RSA key, enforced unless --allow-weak-key is passed`,
	`  # Decode with public key
  jwt-cli decode rs384 --token "eyJhbGciOiJSUzM4NCIsInR5cCI6IkpXVCJ9..." --public-key RS384-public.pem

  # Decode with private key
  jwt-cli decode rs384 --token "$TOKEN" --private-key RS384-private.pem

  # Decode with claims validation and clock skew
  jwt-cli decode rs384 --token "$TOKEN" --public-key RS384-public.pem --validate-claims --clock-skew 30s`,
	cryptojwt.NewRS384DecoderWithPublicKeyFileAndOptions,
	cryptojwt.NewRS384DecoderWithPrivateKeyFileAndOptions,
)

var decodeRS512Cmd = createAsymmetricDecodeCommand(
	rsKeyVocab,
	"rs512",
	"Decode JWT token using RS512 (RSA-SHA512) algorithm",
	`Decode and verify a JWT token signed with RS512.

RS512 uses RSA signature with SHA-512 hash for verification.

Key Requirements:
  - Public or private key in PEM format
  - Key must match the one used for encoding
  - Minimum 2048-bit RSA key, enforced unless --allow-weak-key is passed`,
	`  # Decode with public key
  jwt-cli decode rs512 --token "eyJhbGciOiJSUzUxMiIsInR5cCI6IkpXVCJ9..." --public-key RS512-public.pem

  # Decode with private key
  jwt-cli decode rs512 --token "$TOKEN" --private-key RS512-private.pem

  # Decode with claims validation
  jwt-cli decode rs512 --token "$TOKEN" --public-key RS512-public.pem --validate-claims`,
	cryptojwt.NewRS512DecoderWithPublicKeyFileAndOptions,
	cryptojwt.NewRS512DecoderWithPrivateKeyFileAndOptions,
)
