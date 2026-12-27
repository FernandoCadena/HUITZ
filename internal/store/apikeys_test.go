package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
)

func TestAPIKeys(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	u, _ := st.CreateUser(ctx, domain.User{Username: "m", PasswordHash: "x", Role: "member"})

	k, err := st.CreateAPIKey(ctx, domain.APIKey{UserID: u.ID, Name: "ci", Prefix: "hz_abcd", Hash: "deadbeef"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.GetAPIKeyByHash(ctx, "deadbeef")
	if err != nil || got.UserID != u.ID {
		t.Fatalf("lookup by hash failed: %v %+v", err, got)
	}
	ks, _ := st.ListAPIKeysByUser(ctx, u.ID)
	if len(ks) != 1 {
		t.Fatalf("expected 1 key, got %d", len(ks))
	}
	if err := st.RevokeAPIKey(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetAPIKeyByHash(ctx, "deadbeef"); err == nil {
		t.Fatalf("revoked key must not resolve")
	}
}
