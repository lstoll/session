package dbscproof

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const (
	Type = "dbsc+jwt"

	algES256 = "ES256"
	algRS256 = "RS256"

	maxCompactSize = 16 << 10
	p256CoordBytes = 32
	minRSABits     = 2048
	maxRSABits     = 8192
	rsaExponent    = 65537
)

var (
	// ErrMalformedProof identifies proofs that cannot be parsed or whose JOSE
	// headers do not match the DBSC proof format.
	ErrMalformedProof = errors.New("malformed DBSC proof")
	// ErrInvalidSignature identifies proofs not signed by the expected key.
	ErrInvalidSignature = errors.New("invalid DBSC proof signature")
	// ErrInvalidClaims identifies signed proofs with invalid JWT claims.
	ErrInvalidClaims = errors.New("invalid DBSC proof claims")
	// ErrInvalidKey identifies unsupported or unsafe registered public keys.
	ErrInvalidKey = errors.New("invalid DBSC public key")
)

var b64Strict = base64.RawURLEncoding.Strict()

// RegistrationAlgorithms returns the algorithms to advertise, in preference
// order, in Secure-Session-Registration.
func RegistrationAlgorithms() string {
	return algES256 + " " + algRS256
}

// RegisteredKey is the verified public key material established during registration.
// JWK contains one canonical public JWK, not a JWK set.
type RegisteredKey struct {
	Algorithm string
	JWK       []byte
}

// Registration is the verified result of a registration proof.
type Registration struct {
	Key       RegisteredKey
	Challenge string
}

type proofHeader struct {
	Typ      string         `json:"typ"`
	Alg      string         `json:"alg"`
	JWK      jsontext.Value `json:"jwk,omitempty"`
	Crit     jsontext.Value `json:"crit,omitempty"`
	JKU      jsontext.Value `json:"jku,omitempty"`
	X5U      jsontext.Value `json:"x5u,omitempty"`
	X5C      jsontext.Value `json:"x5c,omitempty"`
	X5T      jsontext.Value `json:"x5t,omitempty"`
	X5TS256  jsontext.Value `json:"x5t#S256,omitempty"`
}

type rawJWK struct {
	Kty string         `json:"kty"`
	Crv string         `json:"crv,omitempty"`
	X   string         `json:"x,omitempty"`
	Y   string         `json:"y,omitempty"`
	N   string         `json:"n,omitempty"`
	E   string         `json:"e,omitempty"`
	Alg string         `json:"alg,omitempty"`
	Use string         `json:"use,omitempty"`
	// Private key fields: any presence is rejected.
	D  jsontext.Value `json:"d,omitempty"`
	P  jsontext.Value `json:"p,omitempty"`
	Q  jsontext.Value `json:"q,omitempty"`
	DP jsontext.Value `json:"dp,omitempty"`
	DQ jsontext.Value `json:"dq,omitempty"`
	QI jsontext.Value `json:"qi,omitempty"`
}

type canonicalECJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type canonicalRSAJWK struct {
	Kty string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type proofClaims struct {
	ID string `json:"jti"`
}

type parsedProof struct {
	header       proofHeader
	signingInput string
	payload      []byte
	signature    []byte
}

// VerifyRegistration verifies a registration proof using its protected JWK
// header and returns canonical key material for later refresh proofs.
func VerifyRegistration(compact string) (Registration, error) {
	p, err := parseProof(compact)
	if err != nil {
		return Registration{}, err
	}
	if p.header.Alg != algES256 && p.header.Alg != algRS256 {
		return Registration{}, fmt.Errorf("%w: unsupported algorithm %q", ErrMalformedProof, p.header.Alg)
	}
	if len(p.header.JWK) == 0 || string(p.header.JWK) == "null" {
		return Registration{}, fmt.Errorf("%w: registration proof is missing protected jwk", ErrMalformedProof)
	}

	pub, canonicalJWK, err := parseAndValidateJWK(p.header.JWK, p.header.Alg)
	if err != nil {
		return Registration{}, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	if err := verifySignature(p.header.Alg, pub, p.signingInput, p.signature); err != nil {
		return Registration{}, fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	challenge, err := parseAndValidateClaims(p.payload)
	if err != nil {
		return Registration{}, err
	}
	return Registration{
		Key: RegisteredKey{
			Algorithm: p.header.Alg,
			JWK:       canonicalJWK,
		},
		Challenge: challenge,
	}, nil
}

// VerifyRefresh verifies a refresh proof with the key established during
// registration.
func VerifyRefresh(compact string, key RegisteredKey) (string, error) {
	if key.Algorithm != algES256 && key.Algorithm != algRS256 {
		return "", fmt.Errorf("%w: unsupported registered algorithm %q", ErrInvalidKey, key.Algorithm)
	}
	p, err := parseProof(compact)
	if err != nil {
		return "", err
	}
	if p.header.Alg != key.Algorithm {
		return "", fmt.Errorf("%w: proof algorithm %q does not match registered algorithm %q", ErrMalformedProof, p.header.Alg, key.Algorithm)
	}
	if len(p.header.JWK) != 0 {
		return "", fmt.Errorf("%w: refresh proof must not contain jwk", ErrMalformedProof)
	}

	pub, _, err := parseAndValidateJWK(key.JWK, key.Algorithm)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	if err := verifySignature(key.Algorithm, pub, p.signingInput, p.signature); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	return parseAndValidateClaims(p.payload)
}

func parseProof(compact string) (parsedProof, error) {
	if len(compact) == 0 || len(compact) > maxCompactSize {
		return parsedProof{}, fmt.Errorf("%w: invalid proof size", ErrMalformedProof)
	}
	headerPart, rest, ok := strings.Cut(compact, ".")
	if !ok || headerPart == "" {
		return parsedProof{}, fmt.Errorf("%w: missing header separator", ErrMalformedProof)
	}
	payloadPart, sigPart, ok := strings.Cut(rest, ".")
	if !ok || payloadPart == "" || sigPart == "" || strings.Contains(sigPart, ".") {
		return parsedProof{}, fmt.Errorf("%w: proof must have exactly three JWS segments", ErrMalformedProof)
	}

	headerBytes, err := b64Strict.DecodeString(headerPart)
	if err != nil {
		return parsedProof{}, fmt.Errorf("%w: decoding header: %v", ErrMalformedProof, err)
	}
	payloadBytes, err := b64Strict.DecodeString(payloadPart)
	if err != nil {
		return parsedProof{}, fmt.Errorf("%w: decoding payload: %v", ErrMalformedProof, err)
	}
	sigBytes, err := b64Strict.DecodeString(sigPart)
	if err != nil {
		return parsedProof{}, fmt.Errorf("%w: decoding signature: %v", ErrMalformedProof, err)
	}

	var hdr proofHeader
	if err := jsonv2.Unmarshal(headerBytes, &hdr); err != nil {
		return parsedProof{}, fmt.Errorf("%w: parsing header: %v", ErrMalformedProof, err)
	}
	if hdr.Typ != Type {
		return parsedProof{}, fmt.Errorf("%w: unexpected proof type %q", ErrMalformedProof, hdr.Typ)
	}
	if len(hdr.Crit) != 0 {
		return parsedProof{}, fmt.Errorf("%w: unsupported crit header", ErrMalformedProof)
	}
	if len(hdr.JKU) != 0 || len(hdr.X5U) != 0 || len(hdr.X5C) != 0 || len(hdr.X5T) != 0 || len(hdr.X5TS256) != 0 {
		return parsedProof{}, fmt.Errorf("%w: disallowed key-reference header", ErrMalformedProof)
	}

	return parsedProof{
		header:       hdr,
		signingInput: compact[:len(headerPart)+1+len(payloadPart)],
		payload:      payloadBytes,
		signature:    sigBytes,
	}, nil
}

func parseAndValidateJWK(raw []byte, algorithm string) (crypto.PublicKey, []byte, error) {
	var j rawJWK
	if err := jsonv2.Unmarshal(raw, &j); err != nil {
		return nil, nil, fmt.Errorf("parsing jwk: %v", err)
	}
	if len(j.D) != 0 || len(j.P) != 0 || len(j.Q) != 0 || len(j.DP) != 0 || len(j.DQ) != 0 || len(j.QI) != 0 {
		return nil, nil, errors.New("jwk must not contain private key parameters")
	}
	if j.Alg != "" && j.Alg != algorithm {
		return nil, nil, errors.New("jwk algorithm does not match proof algorithm")
	}
	if j.Use != "" && j.Use != "sig" {
		return nil, nil, fmt.Errorf("jwk use %q is not sig", j.Use)
	}

	switch algorithm {
	case algES256:
		if j.Kty != "EC" || j.Crv != "P-256" {
			return nil, nil, errors.New("ES256 requires an EC P-256 public key")
		}
		xBytes, err := b64Strict.DecodeString(j.X)
		if err != nil || len(xBytes) != p256CoordBytes {
			return nil, nil, errors.New("ES256 x coordinate must be 32 bytes")
		}
		yBytes, err := b64Strict.DecodeString(j.Y)
		if err != nil || len(yBytes) != p256CoordBytes {
			return nil, nil, errors.New("ES256 y coordinate must be 32 bytes")
		}
		var uncompressed [1 + 2*p256CoordBytes]byte
		uncompressed[0] = 0x04
		copy(uncompressed[1:1+p256CoordBytes], xBytes)
		copy(uncompressed[1+p256CoordBytes:], yBytes)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed[:])
		if err != nil {
			return nil, nil, errors.New("ES256 public key is not a valid P-256 point")
		}
		canonical, err := jsonv2.Marshal(canonicalECJWK{
			Kty: "EC",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(xBytes),
			Y:   base64.RawURLEncoding.EncodeToString(yBytes),
		})
		if err != nil {
			return nil, nil, fmt.Errorf("marshaling canonical EC jwk: %w", err)
		}
		return pub, canonical, nil

	case algRS256:
		if j.Kty != "RSA" {
			return nil, nil, errors.New("RS256 requires an RSA public key")
		}
		nBytes, err := b64Strict.DecodeString(j.N)
		if err != nil || len(nBytes) == 0 || nBytes[0] == 0 {
			return nil, nil, errors.New("invalid RS256 modulus")
		}
		eBytes, err := b64Strict.DecodeString(j.E)
		if err != nil || len(eBytes) == 0 || len(eBytes) > 4 || eBytes[0] == 0 {
			return nil, nil, errors.New("invalid RS256 exponent")
		}
		n := new(big.Int).SetBytes(nBytes)
		bits := n.BitLen()
		if bits < minRSABits || bits > maxRSABits {
			return nil, nil, fmt.Errorf("RS256 requires an RSA public key between %d and %d bits", minRSABits, maxRSABits)
		}
		e := 0
		for _, b := range eBytes {
			e = (e << 8) | int(b)
		}
		if e != rsaExponent {
			return nil, nil, fmt.Errorf("RS256 requires RSA public exponent %d", rsaExponent)
		}
		pub := &rsa.PublicKey{N: n, E: e}
		canonical, err := jsonv2.Marshal(canonicalRSAJWK{
			Kty: "RSA",
			N:   base64.RawURLEncoding.EncodeToString(nBytes),
			E:   base64.RawURLEncoding.EncodeToString(eBytes),
		})
		if err != nil {
			return nil, nil, fmt.Errorf("marshaling canonical RSA jwk: %w", err)
		}
		return pub, canonical, nil

	default:
		return nil, nil, fmt.Errorf("unsupported algorithm %q", algorithm)
	}
}

func verifySignature(algorithm string, pub crypto.PublicKey, signingInput string, sig []byte) error {
	digest := sha256.Sum256([]byte(signingInput))
	switch algorithm {
	case algES256:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("expected ECDSA public key")
		}
		if len(sig) != 2*p256CoordBytes {
			return errors.New("invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(sig[:p256CoordBytes])
		s := new(big.Int).SetBytes(sig[p256CoordBytes:])
		if !ecdsa.Verify(ecPub, digest[:], r, s) {
			return errors.New("ES256 signature verification failed")
		}
		return nil

	case algRS256:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("expected RSA public key")
		}
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sig); err != nil {
			return fmt.Errorf("RS256 signature verification failed: %w", err)
		}
		return nil

	default:
		return fmt.Errorf("unsupported algorithm %q", algorithm)
	}
}

func parseAndValidateClaims(payload []byte) (string, error) {
	var claims proofClaims
	if err := jsonv2.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("%w: parsing claims: %v", ErrInvalidClaims, err)
	}
	if claims.ID == "" {
		return "", fmt.Errorf("%w: missing jti claim", ErrInvalidClaims)
	}
	return claims.ID, nil
}
