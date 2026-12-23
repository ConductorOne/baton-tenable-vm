package connector

import (
	"context"
	"testing"

	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-tenable-vm/pkg/client"
	"github.com/google/uuid"
)

// Tenable's PermissionSubject.type enum declares four values. Doc URL:
// https://developer.tenable.com/reference/io-v3-access-control-permission-create
//
//	User      — a specific user, carries uuid + name
//	UserGroup — a specific group, carries uuid + name
//	AllUsers  — all users in the container, carries neither
//	AllAdmins — all administrators in the container, system-generated only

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
	testGroupUUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	testPermUUID  = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
)

func testSubjectMaps(t *testing.T) (map[string]client.User, map[string]string) {
	t.Helper()
	return map[string]client.User{
			testUserUUID: {ID: 1001, UUID: testUserUUID, Name: "Alice Admin"},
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

	resource, err := parseIntoPermissionResource(context.Background(), perm, nil, usersByUUID, groupsByUUID, map[string]struct{}{})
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
