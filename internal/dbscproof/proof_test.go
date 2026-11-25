package dbscproof

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestVerifyRegistrationAndRefresh(t *testing.T) {
	for _, tt := range []struct {
		name      string
		algorithm string
		private   any
	}{
		{name: "ES256", algorithm: algES256, private: newECDSAKey(t)},
		{name: "RS256", algorithm: algRS256, private: newRSAKey(t)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			registration := signProof(t, tt.algorithm, tt.private, "registration", true, time.Time{})
			result, err := VerifyRegistration(registration)
			if err != nil {
				t.Fatal(err)
			}
			if result.Key.Algorithm != tt.algorithm || result.Challenge != "registration" {
				t.Fatalf("registration = %#v", result)
			}
			var stored map[string]any
			if err := jsonv2.Unmarshal(result.Key.JWK, &stored); err != nil {
				t.Fatal(err)
			}
			for _, priv := range []string{"d", "p", "q", "dp", "dq", "qi"} {
				if _, ok := stored[priv]; ok {
					t.Fatalf("stored registration key contains private field %q", priv)
				}
			}

			refresh := signProof(t, tt.algorithm, tt.private, "refresh", false, time.Time{})
			challenge, err := VerifyRefresh(refresh, result.Key)
			if err != nil || challenge != "refresh" {
				t.Fatalf("refresh = %q, %v", challenge, err)
			}
		})
	}
}

func TestVerifyRegistrationRejectsInvalidProofs(t *testing.T) {
	private := newECDSAKey(t)
	for _, tt := range []struct {
		name     string
		typ      string
		jti      string
		embedJWK bool
	}{
		{name: "missing type", jti: "challenge", embedJWK: true},
		{name: "wrong type", typ: "JWT", jti: "challenge", embedJWK: true},
		{name: "missing jwk", typ: Type, jti: "challenge"},
		{name: "missing jti", typ: Type, embedJWK: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proof := signProofWithType(t, algES256, private, tt.typ, tt.jti, tt.embedJWK, time.Time{})
			if _, err := VerifyRegistration(proof); err == nil {
				t.Fatal("invalid proof accepted")
			}
		})
	}
}

func TestVerifyRefreshRejectsInvalidProofs(t *testing.T) {
	private := newECDSAKey(t)
	registration, err := VerifyRegistration(signProof(t, algES256, private, "registration", true, time.Time{}))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := VerifyRefresh(signProof(t, algES256, private, "refresh", true, time.Time{}), registration.Key); err == nil {
		t.Fatal("refresh proof with embedded JWK accepted")
	}
	if _, err := VerifyRefresh(signProof(t, algES256, newECDSAKey(t), "refresh", false, time.Time{}), registration.Key); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong signature error = %v", err)
	}
	if _, err := VerifyRefresh("not-a-jwt", registration.Key); !errors.Is(err, ErrMalformedProof) {
		t.Fatalf("malformed token error = %v", err)
	}
	rsProof := signProof(t, algRS256, newRSAKey(t), "refresh", false, time.Time{})
	if _, err := VerifyRefresh(rsProof, registration.Key); !errors.Is(err, ErrMalformedProof) {
		t.Fatalf("algorithm switch error = %v", err)
	}
}

func TestVerifyRegistrationAllowsUnspecifiedOptionalClaims(t *testing.T) {
	private := newECDSAKey(t)
	proof := signProof(t, algES256, private, "registration", true, time.Now().Add(-24*time.Hour))
	if _, err := VerifyRegistration(proof); err != nil {
		t.Fatalf("optional iat affected DBSC proof validation: %v", err)
	}
}

func TestCommonJWTAttacksRejected(t *testing.T) {
	private := newECDSAKey(t)
	jwkJSON := ecPublicJWK(t, &private.PublicKey)

	t.Run("oversize_jwt", func(t *testing.T) {
		huge := strings.Repeat("a", maxCompactSize+1)
		if _, err := VerifyRegistration(huge); !errors.Is(err, ErrMalformedProof) {
			t.Fatalf("got %v, want ErrMalformedProof", err)
		}
	})

	t.Run("extra_dots_jwe_shape", func(t *testing.T) {
		if _, err := VerifyRegistration("a.b.c.d.e"); !errors.Is(err, ErrMalformedProof) {
			t.Fatalf("got %v, want ErrMalformedProof", err)
		}
	})

	t.Run("alg_none", func(t *testing.T) {
		hdr := `{"typ":"dbsc+jwt","alg":"none","jwk":` + string(jwkJSON) + `}`
		tok := base64.RawURLEncoding.EncodeToString([]byte(hdr)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte(`{"jti":"c"}`)) + "."
		if _, err := VerifyRegistration(tok); !errors.Is(err, ErrMalformedProof) {
			t.Fatalf("got %v, want ErrMalformedProof", err)
		}
	})

	t.Run("alg_HS256", func(t *testing.T) {
		hdr := `{"typ":"dbsc+jwt","alg":"HS256","jwk":` + string(jwkJSON) + `}`
		tok := base64.RawURLEncoding.EncodeToString([]byte(hdr)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte(`{"jti":"c"}`)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte("sig"))
		if _, err := VerifyRegistration(tok); !errors.Is(err, ErrMalformedProof) {
			t.Fatalf("got %v, want ErrMalformedProof", err)
		}
	})

	t.Run("disallowed_headers_crit_jku_x5u", func(t *testing.T) {
		for _, extra := range []string{
			`,"crit":["exp"]`,
			`,"jku":"https://evil.example/jwks.json"`,
			`,"x5u":"https://evil.example/cert.pem"`,
			`,"x5c":["AAAA"]`,
		} {
			hdr := `{"typ":"dbsc+jwt","alg":"ES256","jwk":` + string(jwkJSON) + extra + `}`
			tok := signRaw(t, algES256, private, hdr, `{"jti":"c"}`)
			if _, err := VerifyRegistration(tok); !errors.Is(err, ErrMalformedProof) {
				t.Fatalf("header %s: got %v, want ErrMalformedProof", extra, err)
			}
		}
	})

	t.Run("case_sensitive_header_and_claims", func(t *testing.T) {
		hdr := `{"TYP":"dbsc+jwt","alg":"ES256","jwk":` + string(jwkJSON) + `}`
		tok := signRaw(t, algES256, private, hdr, `{"jti":"c"}`)
		if _, err := VerifyRegistration(tok); !errors.Is(err, ErrMalformedProof) {
			t.Fatalf("uppercase TYP: got %v, want ErrMalformedProof", err)
		}

		hdr2 := `{"typ":"dbsc+jwt","alg":"ES256","jwk":` + string(jwkJSON) + `}`
		tok2 := signRaw(t, algES256, private, hdr2, `{"JTI":"c"}`)
		if _, err := VerifyRegistration(tok2); !errors.Is(err, ErrInvalidClaims) {
			t.Fatalf("uppercase JTI: got %v, want ErrInvalidClaims", err)
		}
	})

	t.Run("duplicate_json_keys_rejected", func(t *testing.T) {
		hdr := `{"typ":"dbsc+jwt","alg":"ES256","alg":"ES256","jwk":` + string(jwkJSON) + `}`
		tok := signRaw(t, algES256, private, hdr, `{"jti":"c"}`)
		if _, err := VerifyRegistration(tok); !errors.Is(err, ErrMalformedProof) {
			t.Fatalf("dup alg: got %v, want ErrMalformedProof", err)
		}

		hdr2 := `{"typ":"dbsc+jwt","alg":"ES256","jwk":` + string(jwkJSON) + `}`
		tok2 := signRaw(t, algES256, private, hdr2, `{"jti":"a","jti":"b"}`)
		if _, err := VerifyRegistration(tok2); !errors.Is(err, ErrInvalidClaims) {
			t.Fatalf("dup jti: got %v, want ErrInvalidClaims", err)
		}
	})

	t.Run("jwk_with_private_key_d_rejected", func(t *testing.T) {
		pubBytes, err := private.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		privBytes, err := private.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		privJWK := `{"kty":"EC","crv":"P-256","x":"` +
			base64.RawURLEncoding.EncodeToString(pubBytes[1:33]) + `","y":"` +
			base64.RawURLEncoding.EncodeToString(pubBytes[33:65]) + `","d":"` +
			base64.RawURLEncoding.EncodeToString(privBytes) + `"}`
		hdr := `{"typ":"dbsc+jwt","alg":"ES256","jwk":` + privJWK + `}`
		tok := signRaw(t, algES256, private, hdr, `{"jti":"c"}`)
		if _, err := VerifyRegistration(tok); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("private jwk: got %v, want ErrInvalidKey", err)
		}
	})

	t.Run("off_curve_ec_point_rejected", func(t *testing.T) {
		badJWK := `{"kty":"EC","crv":"P-256","x":"` +
			base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `","y":"` +
			base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `"}`
		hdr := `{"typ":"dbsc+jwt","alg":"ES256","jwk":` + badJWK + `}`
		tok := signRaw(t, algES256, private, hdr, `{"jti":"c"}`)
		if _, err := VerifyRegistration(tok); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("off-curve point: got %v, want ErrInvalidKey", err)
		}
	})
}

func TestValidateRSAKeyPolicy(t *testing.T) {
	private := newRSAKey(t)
	for _, key := range []*rsa.PublicKey{
		{N: private.N, E: 1},
		{N: private.N, E: 65536},
		{N: new(big.Int).Lsh(big.NewInt(1), minRSABits-2), E: rsaExponent},
	} {
		raw := rsaPublicJWK(t, key)
		if _, _, err := parseAndValidateJWK(raw, algRS256); err == nil {
			t.Fatal("unsafe RSA key accepted")
		}
	}
}

func signProof(t *testing.T, algorithm string, private any, challenge string, embedJWK bool, issuedAt time.Time) string {
	t.Helper()
	return signProofWithType(t, algorithm, private, Type, challenge, embedJWK, issuedAt)
}

func signProofWithType(t *testing.T, algorithm string, private any, typ, challenge string, embedJWK bool, issuedAt time.Time) string {
	t.Helper()
	hdr := map[string]any{"alg": algorithm}
	if typ != "" {
		hdr["typ"] = typ
	}
	if embedJWK {
		switch k := private.(type) {
		case *ecdsa.PrivateKey:
			pubBytes, err := k.PublicKey.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			hdr["jwk"] = canonicalECJWK{
				Kty: "EC",
				Crv: "P-256",
				X:   base64.RawURLEncoding.EncodeToString(pubBytes[1:33]),
				Y:   base64.RawURLEncoding.EncodeToString(pubBytes[33:65]),
			}
		case *rsa.PrivateKey:
			hdr["jwk"] = canonicalRSAJWK{
				Kty: "RSA",
				N:   base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
			}
		}
	}
	claims := map[string]any{}
	if challenge != "" {
		claims["jti"] = challenge
	}
	if !issuedAt.IsZero() {
		claims["iat"] = issuedAt.Unix()
	}
	hdrBytes, err := jsonv2.Marshal(hdr)
	if err != nil {
		t.Fatal(err)
	}
	claimsBytes, err := jsonv2.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return signRaw(t, algorithm, private, string(hdrBytes), string(claimsBytes))
}

func signRaw(t *testing.T, algorithm string, private any, hdrJSON, payloadJSON string) string {
	t.Helper()
	signingInput := base64.RawURLEncoding.EncodeToString([]byte(hdrJSON)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	digest := sha256.Sum256([]byte(signingInput))

	var sig []byte
	switch algorithm {
	case algES256:
		r, s, err := ecdsa.Sign(rand.Reader, private.(*ecdsa.PrivateKey), digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(pad32(r.Bytes()), pad32(s.Bytes())...)
	case algRS256:
		var err error
		sig, err = rsa.SignPKCS1v15(rand.Reader, private.(*rsa.PrivateKey), crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unsupported test alg %q", algorithm)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func ecPublicJWK(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	pubBytes, err := pub.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	b, err := jsonv2.Marshal(canonicalECJWK{
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(pubBytes[1:33]),
		Y:   base64.RawURLEncoding.EncodeToString(pubBytes[33:65]),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rsaPublicJWK(t *testing.T, pub *rsa.PublicKey) []byte {
	t.Helper()
	b, err := jsonv2.Marshal(canonicalRSAJWK{
		Kty: "RSA",
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func newECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, minRSABits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
