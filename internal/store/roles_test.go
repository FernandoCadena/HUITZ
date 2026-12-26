package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
)

func TestOwnershipAndRoles(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "roles.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	admin, _ := st.CreateUser(ctx, domain.User{Username: "admin", PasswordHash: "x", Role: "admin"})
	member, _ := st.CreateUser(ctx, domain.User{Username: "m", PasswordHash: "x", Role: "member"})
	if !admin.IsAdmin() || member.IsAdmin() {
		t.Fatalf("role flags wrong: admin=%v member=%v", admin.IsAdmin(), member.IsAdmin())
	}

	coA, _ := st.CreateCompany(ctx, "owned-by-member")
	_ = st.SetCompanyOwner(ctx, coA.ID, member.ID)
	coB, _ := st.CreateCompany(ctx, "owned-by-admin")
	_ = st.SetCompanyOwner(ctx, coB.ID, admin.ID)

	mine, _ := st.ListCompaniesByOwner(ctx, member.ID)
	if len(mine) != 1 || mine[0].ID != coA.ID {
		t.Fatalf("member should see exactly their own engagement, got %+v", mine)
	}
	all, _ := st.ListCompanies(ctx)
	if len(all) != 2 {
		t.Fatalf("admin listing should see all, got %d", len(all))
	}
	if got, _ := st.GetCompany(ctx, coA.ID); got.OwnerID != member.ID {
		t.Fatalf("owner not persisted: %q", got.OwnerID)
	}

	// role change + last-admin is countable
	_ = st.SetUserRole(ctx, member.ID, "admin")
	us, _ := st.ListUsers(ctx)
	if len(us) != 2 {
		t.Fatalf("expected 2 users, got %d", len(us))
	}
}
