package connector

import (
	"context"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-tenable-vm/pkg/client"
	"github.com/google/uuid"
)

func mustUUID(t *testing.T, s string) uuid.UUID {
	t.Helper()
	u, err := uuid.Parse(s)
	if err != nil {
		t.Fatalf("parsing uuid %q: %v", s, err)
	}
	return u
}

const (
	testUserUUID  = "11111111-1111-4111-8111-111111111111"
	testUser2UUID = "22222222-2222-4222-8222-222222222222"
	testGroupUUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	testPermUUID  = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
)

func testSubjectMaps(t *testing.T) (map[string]client.User, map[string]string) {
	t.Helper()
	return map[string]client.User{
			testUserUUID: {ID: 1001, UUID: testUserUUID, Name: "Alice Admin", Permissions: 64, RbacRoles: []client.Role{{Name: "Administrator"}}},
		}, map[string]string{
			testGroupUUID: "101",
		}
}

// TestParseIntoPermissionResource_HandledSubjects is the positive control: the
// two subject types the connector implements resolve to synced resource IDs.
func TestParseIntoPermissionResource_HandledSubjects(t *testing.T) {
	usersByUUID, groupsByUUID := testSubjectMaps(t)

	perm := &client.Permission{
		UUID:    mustUUID(t, testPermUUID),
		Name:    "All Assets [CanView]",
		Actions: []string{"CanView"},
		Subjects: []client.TenableObject{
			{Type: subjectTypeUser, UUID: mustUUID(t, testUserUUID), Name: "Alice Admin"},
			{Type: subjectTypeGroup, UUID: mustUUID(t, testGroupUUID), Name: "Engineering"},
		},
	}

	resource, err := parseIntoPermissionResource(context.Background(), perm, nil, usersByUUID, groupsByUUID)
	if err != nil {
		t.Fatalf("parseIntoPermissionResource: %v", err)
	}

	gotUsers, ok := rs.GetProfileStringValue(resource.GetProfile(), fieldUserSubjectIDs)
	if !ok || gotUsers != "1001" {
		t.Errorf("%s = %q (present=%v), want %q", fieldUserSubjectIDs, gotUsers, ok, "1001")
	}

	gotGroups, ok := rs.GetProfileStringValue(resource.GetProfile(), fieldGroupSubjectIDs)
	if !ok || gotGroups != "101" {
		t.Errorf("%s = %q (present=%v), want %q", fieldGroupSubjectIDs, gotGroups, ok, "101")
	}
}

func TestParseIntoPermissionResource_ContainerWideSubjects(t *testing.T) {
	usersByUUID := map[string]client.User{
		testUserUUID:  {ID: 1001, UUID: testUserUUID, Permissions: 64},
		testUser2UUID: {ID: 1002, UUID: testUser2UUID, Permissions: 16},
	}
	alice := client.TenableObject{Type: subjectTypeUser, UUID: mustUUID(t, testUserUUID)}
	bob := client.TenableObject{Type: subjectTypeUser, UUID: mustUUID(t, testUser2UUID)}

	for _, tc := range []struct {
		name         string
		subjects     []client.TenableObject
		wantExplicit string
		wantSystem   string
	}{
		{"AllUsers covers every user", []client.TenableObject{{Type: subjectTypeAllUsers}}, "", "1001,1002"},
		{"AllAdmins covers administrators only", []client.TenableObject{{Type: subjectTypeAllAdmins}}, "", "1001"},
		{"an explicit user is not repeated", []client.TenableObject{{Type: subjectTypeAllUsers}, alice}, "1001", "1002"},
		{"an unknown type is skipped, the rest kept", []client.TenableObject{{Type: "BadType"}, bob}, "1002", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			perm := &client.Permission{UUID: mustUUID(t, testPermUUID), Name: tc.name, Subjects: tc.subjects}
			resource, err := parseIntoPermissionResource(context.Background(), perm, nil, usersByUUID, map[string]string{})
			if err != nil {
				t.Fatalf("parseIntoPermissionResource: %v", err)
			}
			explicit, _ := rs.GetProfileStringValue(resource.GetProfile(), fieldUserSubjectIDs)
			system, _ := rs.GetProfileStringValue(resource.GetProfile(), fieldSystemUserSubjectIDs)
			if explicit != tc.wantExplicit || system != tc.wantSystem {
				t.Errorf("explicit = %q, system = %q; want %q, %q", explicit, system, tc.wantExplicit, tc.wantSystem)
			}
		})
	}
}

func TestGrants_ContainerWideGrantsAreImmutable(t *testing.T) {
	perm := &client.Permission{UUID: mustUUID(t, testPermUUID), Subjects: []client.TenableObject{{Type: subjectTypeAllUsers}}}
	usersByUUID, _ := testSubjectMaps(t)
	resource, err := parseIntoPermissionResource(context.Background(), perm, nil, usersByUUID, map[string]string{})
	if err != nil {
		t.Fatalf("parseIntoPermissionResource: %v", err)
	}

	grants, _, err := newPermissionBuilder(nil, nil).Grants(context.Background(), resource, rs.SyncOpAttrs{})
	if err != nil || len(grants) != 1 {
		t.Fatalf("Grants = %d grants, err %v; want 1", len(grants), err)
	}
	annos := annotations.Annotations(grants[0].GetAnnotations())
	if !annos.Contains(&v2.GrantImmutable{}) {
		t.Errorf("grant for %s is missing GrantImmutable", grants[0].GetPrincipal().GetId().GetResource())
	}
}
