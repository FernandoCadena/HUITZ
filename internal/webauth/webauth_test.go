package webauth

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

func TestPasswordHashVerify(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, "correct horse battery") {
		t.Error("correct password should verify")
	}
	if VerifyPassword(h, "wrong") {
		t.Error("wrong password must not verify")
	}
}

func TestPasswordPolicy(t *testing.T) {
	if PasswordPolicy("short", "u") == "" {
		t.Error("short password should be rejected")
	}
	if PasswordPolicy("kd3n4", "kd3n4") == "" {
		t.Error("password equal to username should be rejected")
	}
	if PasswordPolicy("a-strong-passphrase", "kd3n4") != "" {
		t.Error("acceptable password rejected")
	}
}

func TestHashTokenDeterministicAndHidesRaw(t *testing.T) {
	tok := NewToken()
	if tok == "" || len(tok) != 64 {
		t.Fatalf("token looks wrong: %q", tok)
	}
	if HashToken(tok) != HashToken(tok) {
		t.Error("hash must be deterministic")
	}
	if HashToken(tok) == tok {
		t.Error("stored id must not equal the raw token")
	}
}

func TestTOTPRoundTrip(t *testing.T) {
	secret := NewTOTPSecret()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).
		DecodeString(strings.ToUpper(secret))
	if err != nil {
		t.Fatal(err)
	}
	code := totpAt(key, time.Now().Unix()/30)
	if !VerifyTOTP(secret, code) {
		t.Error("freshly generated code should verify")
	}
	if code != "000000" && VerifyTOTP(secret, "000000") {
		t.Error("arbitrary wrong code should not verify")
	}
}
