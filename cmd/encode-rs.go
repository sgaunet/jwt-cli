package cmd

import (
	"github.com/sgaunet/jwt-cli/pkg/cryptojwt"
)

var encodeRS256Cmd = createAsymmetricEncodeCommand(
	rsKeyVocab,
	"rs256",
	"Encode JWT token using RS256 (RSA-SHA256) algorithm",
	`Encode a JSON payload into a JWT token signed with RS256.

RS256 uses RSA signature with SHA-256 hash. It requires a private key
for signing and the corresponding public key for verification. This is
an asymmetric algorithm suitable for scenarios where the token issuer
and validator are different entities.

Key Requirements:
  - Private key in PEM format
  - Minimum 2048-bit RSA key, enforced unless --allow-weak-key is passed
  - Generate keys with: jwt-cli genkeys rs256`,
	`  # Encode with private key
  jwt-cli encode rs256 --payload '{"user":"alice","role":"admin"}' --private-key RS256-private.pem

  # Encode with expiration
  jwt-cli encode rs256 --payload '{"user":"alice","exp":1893456000}' --private-key RS256-private.pem

  # Encode from file and store token
  TOKEN=$(jwt-cli encode rs256 --payload "$(cat payload.json)" --private-key RS256-private.pem)`,
	cryptojwt.NewRS256EncoderWithOptions,
)

var encodeRS384Cmd = createAsymmetricEncodeCommand(
	rsKeyVocab,
	"rs384",
	"Encode JWT token using RS384 (RSA-SHA384) algorithm",
	`Encode a JSON payload into a JWT token signed with RS384.

RS384 uses RSA signature with SHA-384 hash. It requires a private key
for signing and the corresponding public key for verification.

Key Requirements:
  - Private key in PEM format
  - Minimum 2048-bit RSA key, enforced unless --allow-weak-key is passed
  - Generate keys with: jwt-cli genkeys rs384`,
	`  # Encode with private key
  jwt-cli encode rs384 --payload '{"user":"alice","role":"admin"}' --private-key RS384-private.pem

  # Store token in variable
  TOKEN=$(jwt-cli encode rs384 --payload '{"user":"alice"}' --private-key RS384-private.pem)`,
	cryptojwt.NewRS384EncoderWithOptions,
)

var encodeRS512Cmd = createAsymmetricEncodeCommand(
	rsKeyVocab,
	"rs512",
	"Encode JWT token using RS512 (RSA-SHA512) algorithm",
	`Encode a JSON payload into a JWT token signed with RS512.

RS512 uses RSA signature with SHA-512 hash. It requires a private key
for signing and the corresponding public key for verification.

Key Requirements:
  - Private key in PEM format
  - Minimum 2048-bit RSA key, enforced unless --allow-weak-key is passed
  - Generate keys with: jwt-cli genkeys rs512`,
	`  # Encode with private key
  jwt-cli encode rs512 --payload '{"user":"alice","role":"admin"}' --private-key RS512-private.pem

  # Store token in variable
  TOKEN=$(jwt-cli encode rs512 --payload '{"user":"alice"}' --private-key RS512-private.pem)`,
	cryptojwt.NewRS512EncoderWithOptions,
)
