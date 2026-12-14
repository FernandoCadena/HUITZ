// Package webauth holds the security primitives behind HUITZ's web UI:
// password hashing (bcrypt), opaque session-token generation and hashing,
// CSRF-token generation, and TOTP (RFC 6238) for optional MFA. It has no HTTP
// knowledge; the web package composes these into middleware and handlers.
package webauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// --- passwords ---

// bcryptCost balances security and latency; 12 is a sound default in 2025+.
const bcryptCost = 12

// HashPassword returns a bcrypt hash of the password.
func HashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	return string(b), err
}

// VerifyPassword reports whether pw matches the stored bcrypt hash.
func VerifyPassword(hash, pw string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

// PasswordPolicy reports why a password is unacceptable, or "" when acceptable.
// Minimal but real: length floor and not equal to the username.
func PasswordPolicy(pw, username string) string {
	if len(pw) < 10 {
		return "password must be at least 10 characters"
	}
	if strings.EqualFold(strings.TrimSpace(pw), strings.TrimSpace(username)) {
		return "password must not equal the username"
	}
	return ""
}

// --- tokens & sessions ---

// NewToken returns a 256-bit URL-safe random token (the raw session cookie
// value, or a CSRF token).
func NewToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// rand.Read failing is catastrophic; surface a non-usable token.
		return ""
	}
	return hex.EncodeToString(b)
}

// HashToken returns sha256(token) hex — the value stored as a session id so a
// database leak never yields a usable cookie.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ConstantTimeEqual compares two secrets without timing leaks.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// --- TOTP (RFC 6238, SHA-1, 6 digits, 30s step) ---

// NewTOTPSecret returns a base32 (no padding) 160-bit secret.
func NewTOTPSecret() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return strings.TrimRight(base32.StdEncoding.EncodeToString(b), "=")
}

// TOTPURI builds an otpauth:// URI for authenticator apps / QR codes.
func TOTPURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	v := url.Values{}
	v.Set("secret", secret)
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", "6")
	v.Set("period", "30")
	return "otpauth://totp/" + label + "?" + v.Encode()
}

// VerifyTOTP checks a 6-digit code against the secret, allowing ±1 time step
// for clock skew.
func VerifyTOTP(secret, code string) bool {
	secret = strings.ToUpper(strings.TrimSpace(strings.ReplaceAll(secret, " ", "")))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return false
	}
	code = strings.TrimSpace(code)
	step := time.Now().Unix() / 30
	for _, d := range []int64{-1, 0, 1} {
		if ConstantTimeEqual(totpAt(key, step+d), code) {
			return true
		}
	}
	return false
}

func totpAt(key []byte, counter int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(counter))
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	v := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", v%1000000)
}
