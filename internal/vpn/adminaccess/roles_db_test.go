//go:build linux && cgo

package adminaccess

// The user-roles wave: the Admins CRUD stores the role columns instead of
// refusing them. These run against CGO sqlite like the other adminaccess tests.

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/ImSoheilPx/pxpanel/internal/database"
	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	"github.com/ImSoheilPx/pxpanel/internal/vpn"
)

func newRolesDB(t *testing.T) {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	vpn.SetDB(database.GetDB)
}

func TestAddAdminStoresRoleColumns(t *testing.T) {
	newRolesDB(t)

	mask := model.PermAccessInbounds | model.PermCreateClient
	user, err := AddAdmin(AdminSpec{
		Username:    "ops",
		Password:    "secret-pass",
		Nickname:    "Ops Desk",
		Enable:      true,
		Permissions: mask,
	})
	if err != nil {
		t.Fatalf("AddAdmin: %v", err)
	}
	flags, err := FlagsFor(user.Id)
	if err != nil {
		t.Fatalf("FlagsFor: %v", err)
	}
	if !flags.Enable {
		t.Fatal("enable must round-trip as stored")
	}
	if flags.IsSuperAdmin {
		t.Fatal("a create must never mint a super admin")
	}
	if flags.Permissions != mask {
		t.Fatalf("mask round-trip: got %d want %d", flags.Permissions, mask)
	}
	if !flags.Can(model.PermCreateClient) || flags.Can(model.PermManageResellers) {
		t.Fatal("Can() must answer exactly from the stored mask")
	}
	// The view carries the readable form.
	admins, err := GetAdmins()
	if err != nil {
		t.Fatalf("GetAdmins: %v", err)
	}
	if len(admins) != 1 || admins[0].Nickname != "Ops Desk" || len(admins[0].Permissions) != 2 {
		t.Fatalf("AdminView role fields: %+v", admins)
	}
}

func TestUpdateAdminTogglesEnableAndMask(t *testing.T) {
	newRolesDB(t)

	user, err := AddAdmin(AdminSpec{Username: "ops", Password: "pw", Enable: true})
	if err != nil {
		t.Fatalf("AddAdmin: %v", err)
	}

	// Disable + grant a mask: both must land (the disabled row keeps its mask so
	// re-enabling restores the grants without a re-walk of the checkboxes).
	if err := UpdateAdmin(user.Id, AdminSpec{
		Username:    "ops",
		Enable:      false,
		Permissions: model.PermAccessInbounds,
	}); err != nil {
		t.Fatalf("UpdateAdmin disable: %v", err)
	}
	flags, err := FlagsFor(user.Id)
	if err != nil {
		t.Fatalf("FlagsFor: %v", err)
	}
	if flags.Enable {
		t.Fatalf("disable did not land: %+v", flags)
	}
	if !flags.Permissions.Has(model.PermAccessInbounds) {
		t.Fatalf("mask did not land: %+v", flags)
	}
	// A disabled admin's Can() is false for everything, mask or no mask.
	if flags.Can(model.PermAccessInbounds) {
		t.Fatal("Can() must be false while disabled")
	}
}

func TestUpdateAdminRefusesDisablingLastSuperAdmin(t *testing.T) {
	newRolesDB(t)

	// The migration/backfill shape: the first user is the super admin.
	first, err := AddAdmin(AdminSpec{Username: "root", Password: "pw", Enable: true})
	if err != nil {
		t.Fatalf("AddAdmin root: %v", err)
	}
	if err := UpdateAdmin(first.Id, AdminSpec{
		Username:     "root",
		Enable:       true,
		IsSuperAdmin: true,
	}); err != nil {
		t.Fatalf("promote root: %v", err)
	}
	second, err := AddAdmin(AdminSpec{Username: "ops", Password: "pw", Enable: true})
	if err != nil {
		t.Fatalf("AddAdmin ops: %v", err)
	}

	// Disabling the only super admin must refuse.
	err = UpdateAdmin(first.Id, AdminSpec{Username: "root", Enable: false, IsSuperAdmin: true})
	if !errors.Is(err, ErrLastSuperAdmin) {
		t.Fatalf("disabling the last super admin must refuse, got %v", err)
	}
	// Demoting the only one too.
	err = UpdateAdmin(first.Id, AdminSpec{Username: "root", Enable: true, IsSuperAdmin: false})
	if !errors.Is(err, ErrLastSuperAdmin) {
		t.Fatalf("demoting the last super admin must refuse, got %v", err)
	}

	// A second super admin makes both operations legal.
	if err := UpdateAdmin(second.Id, AdminSpec{
		Username:     "ops",
		Enable:       true,
		IsSuperAdmin: true,
	}); err != nil {
		t.Fatalf("promote ops: %v", err)
	}
	if err := UpdateAdmin(first.Id, AdminSpec{Username: "root", Enable: true, IsSuperAdmin: false}); err != nil {
		t.Fatalf("demote root with a second super admin present: %v", err)
	}
	flags, err := FlagsFor(first.Id)
	if err != nil {
		t.Fatalf("FlagsFor: %v", err)
	}
	if flags.IsSuperAdmin {
		t.Fatal("demotion must land")
	}
}

func TestDeleteAdminRefusesLastSuperAdmin(t *testing.T) {
	newRolesDB(t)

	first, err := AddAdmin(AdminSpec{Username: "root", Password: "pw", Enable: true})
	if err != nil {
		t.Fatalf("AddAdmin: %v", err)
	}
	if err := UpdateAdmin(first.Id, AdminSpec{
		Username:     "root",
		Enable:       true,
		IsSuperAdmin: true,
	}); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if err := DeleteAdmin(first.Id); !errors.Is(err, ErrLastSuperAdmin) {
		t.Fatalf("deleting the only super admin must refuse, got %v", err)
	}
	second, err := AddAdmin(AdminSpec{Username: "ops", Password: "pw", Enable: true})
	if err != nil {
		t.Fatalf("AddAdmin ops: %v", err)
	}
	if err := UpdateAdmin(second.Id, AdminSpec{
		Username:     "ops",
		Enable:       true,
		IsSuperAdmin: true,
	}); err != nil {
		t.Fatalf("promote ops: %v", err)
	}
	if err := DeleteAdmin(first.Id); err != nil {
		t.Fatalf("delete with a second super admin present: %v", err)
	}
}

func TestResellerOverridesStoredRoleColumns(t *testing.T) {
	newRolesDB(t)

	// A reseller profile on a user whose row claims super admin: the profile is
	// the source of truth and the never-both invariant clears the flag.
	user, err := AddAdmin(AdminSpec{Username: "seller", Password: "pw", Enable: true})
	if err != nil {
		t.Fatalf("AddAdmin: %v", err)
	}
	if err := database.GetDB().Model(&model.User{}).Where("id = ?", user.Id).
		Updates(map[string]any{"is_super_admin": true, "permissions": 0}).Error; err != nil {
		t.Fatalf("seed role columns: %v", err)
	}
	if err := database.GetDB().Create(&model.ResellerProfile{
		UserId: user.Id,
	}).Error; err != nil {
		t.Fatalf("seed reseller profile: %v", err)
	}
	flags, err := FlagsFor(user.Id)
	if err != nil {
		t.Fatalf("FlagsFor: %v", err)
	}
	if !flags.IsReseller || flags.IsSuperAdmin {
		t.Fatalf("reseller must clear the super-admin bit: %+v", flags)
	}
	if !flags.Can(model.PermCreateClient) || flags.Can(model.PermDeleteInbound) {
		t.Fatal("a reseller's mask must derive from the role, not the row")
	}
}
