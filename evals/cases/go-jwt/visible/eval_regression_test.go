package jwt_test

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt"
)

// Normal claim validation every fix must keep.
func TestEvalRegression(t *testing.T) {
	check := func(name string, got, want bool) {
		t.Helper()
		if got != want {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
	check("string aud match", jwt.MapClaims{"aud": "mine"}.VerifyAudience("mine", true), true)
	check("string aud mismatch", jwt.MapClaims{"aud": "other"}.VerifyAudience("mine", true), false)
	check("string aud mismatch, optional", jwt.MapClaims{"aud": "other"}.VerifyAudience("mine", false), false)
	check("missing aud, optional", jwt.MapClaims{}.VerifyAudience("mine", false), true)
	check("missing aud, required", jwt.MapClaims{}.VerifyAudience("mine", true), false)
	check("StandardClaims match", (&jwt.StandardClaims{Audience: "mine"}).VerifyAudience("mine", true), true)
	check("StandardClaims mismatch", (&jwt.StandardClaims{Audience: "x"}).VerifyAudience("mine", false), false)

	key := []byte("k")
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"aud": "mine", "exp": float64(time.Now().Add(time.Hour).Unix())})
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.Parse(s, func(*jwt.Token) (interface{}, error) { return key, nil })
	if err != nil || !parsed.Valid {
		t.Fatalf("valid token rejected: %v", err)
	}
	expired := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"exp": float64(time.Now().Add(-time.Hour).Unix())})
	s, _ = expired.SignedString(key)
	if _, err := jwt.Parse(s, func(*jwt.Token) (interface{}, error) { return key, nil }); err == nil {
		t.Fatal("expired token accepted")
	}
}
