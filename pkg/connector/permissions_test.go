package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-tenable-vm/pkg/client"
	"github.com/google/uuid"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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

	resource, err := parseIntoPermissionResource(context.Background(), perm, nil, usersByUUID, groupsByUUID, nil)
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
		{"an explicit user covered by AllUsers is stored once", []client.TenableObject{{Type: subjectTypeAllUsers}, alice}, "", "1001,1002"},
		{"an explicit non-admin stays beside AllAdmins", []client.TenableObject{{Type: subjectTypeAllAdmins}, bob}, "1002", "1001"},
		{"an explicit admin covered by AllAdmins is stored once", []client.TenableObject{{Type: subjectTypeAllAdmins}, alice}, "", "1001"},
		{"an unknown type is skipped, the rest kept", []client.TenableObject{{Type: "BadType"}, bob}, "1002", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			perm := &client.Permission{UUID: mustUUID(t, testPermUUID), Name: tc.name, Subjects: tc.subjects}
			resource, err := parseIntoPermissionResource(context.Background(), perm, nil, usersByUUID, map[string]string{}, nil)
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
	resource, err := parseIntoPermissionResource(context.Background(), perm, nil, usersByUUID, map[string]string{}, nil)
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

func TestGrants_ExplicitAdminBesideAllAdminsIsImmutable(t *testing.T) {
	usersByUUID := map[string]client.User{
		testUserUUID:  {ID: 1001, UUID: testUserUUID, Permissions: 64},
		testUser2UUID: {ID: 1002, UUID: testUser2UUID, Permissions: 16},
	}
	perm := &client.Permission{
		UUID: mustUUID(t, testPermUUID),
		Subjects: []client.TenableObject{
			{Type: subjectTypeAllAdmins},
			{Type: subjectTypeUser, UUID: mustUUID(t, testUserUUID)},
			{Type: subjectTypeUser, UUID: mustUUID(t, testUser2UUID)},
		},
	}
	resource, err := parseIntoPermissionResource(context.Background(), perm, nil, usersByUUID, map[string]string{}, nil)
	if err != nil {
		t.Fatalf("parseIntoPermissionResource: %v", err)
	}
	grants, _, err := newPermissionBuilder(nil, nil).Grants(context.Background(), resource, rs.SyncOpAttrs{})
	if err != nil || len(grants) != 2 {
		t.Fatalf("Grants = %d grants, err %v; want 2", len(grants), err)
	}
	for _, g := range grants {
		id := g.GetPrincipal().GetId().GetResource()
		annos := annotations.Annotations(g.GetAnnotations())
		immutable := annos.Contains(&v2.GrantImmutable{})
		switch id {
		case "1001":
			if !immutable {
				t.Errorf("admin %s covered by AllAdmins is mutable", id)
			}
		case "1002":
			if immutable {
				t.Errorf("non-admin %s beside AllAdmins is immutable", id)
			}
		default:
			t.Errorf("unexpected principal %s", id)
		}
	}
}

func TestParseIntoPermissionResource_UnknownSubjectTypeWarnsOnce(t *testing.T) {
	var buf bytes.Buffer
	logger := zap.New(zapcore.NewCore(
		zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()),
		zapcore.AddSync(&buf),
		zapcore.WarnLevel,
	))
	ctx := ctxzap.ToContext(context.Background(), logger)
	usersByUUID := map[string]client.User{
		testUser2UUID: {ID: 1002, UUID: testUser2UUID, Permissions: 16},
	}
	bob := client.TenableObject{Type: subjectTypeUser, UUID: mustUUID(t, testUser2UUID)}
	seen := map[string]struct{}{}
	for _, subjects := range [][]client.TenableObject{
		{{Type: "BadType"}, bob},
		{{Type: "BadType"}},
		{{Type: "OtherType"}},
	} {
		perm := &client.Permission{UUID: mustUUID(t, testPermUUID), Name: "p", Subjects: subjects}
		if _, err := parseIntoPermissionResource(ctx, perm, nil, usersByUUID, map[string]string{}, seen); err != nil {
			t.Fatalf("parseIntoPermissionResource: %v", err)
		}
	}
	bad, other := 0, 0
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.Contains(line, `"subject_type":"BadType"`) {
			bad++
		}
		if strings.Contains(line, `"subject_type":"OtherType"`) {
			other++
		}
	}
	if bad != 1 || other != 1 {
		t.Fatalf("BadType warns = %d, OtherType warns = %d; want 1 and 1\n%s", bad, other, buf.String())
	}
}

func TestRevoke_ResidualContainerWideAccessIsRejected(t *testing.T) {
	aliceUUID := mustUUID(t, testUserUUID)
	bobUUID := mustUUID(t, testUser2UUID)

	var mu sync.Mutex
	var perm client.Permission
	var puts int
	var putSubjects []client.TenableObject

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/users/"):
			id := strings.TrimPrefix(r.URL.Path, "/users/")
			users := map[string]client.User{
				"1001": {ID: 1001, UUID: testUserUUID, Permissions: 64, RbacRoles: []client.Role{{Name: adminRoleName}}},
				"1002": {ID: 1002, UUID: testUser2UUID, Permissions: 16, RbacRoles: []client.Role{{Name: "Scan Manager"}}},
			}
			user, ok := users[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if err := json.NewEncoder(w).Encode(user); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v3/access-control/permissions/"):
			mu.Lock()
			defer mu.Unlock()
			if err := json.NewEncoder(w).Encode(perm); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/v3/access-control/permissions/"):
			var body client.PermissionUpdateBody
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			puts++
			putSubjects = body.Subjects
			perm.Subjects = body.Subjects
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			if _, err := w.Write([]byte(`{}`)); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	ctx := ctxzap.ToContext(context.Background(), zap.NewNop())
	cli, err := client.NewClient(ctx, "test-access-key", "test-secret-key", srv.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	builder := newPermissionBuilder(cli, nil)

	grantFor := func(permID string, userID string) *v2.Grant {
		return &v2.Grant{
			Principal: &v2.Resource{Id: &v2.ResourceId{ResourceType: userResourceType.Id, Resource: userID}},
			Entitlement: &v2.Entitlement{Resource: &v2.Resource{
				Id: &v2.ResourceId{ResourceType: permissionResourceType.Id, Resource: permID},
			}},
		}
	}

	for _, tc := range []struct {
		name         string
		permID       string
		userID       string
		subjects     []client.TenableObject
		wantCode     codes.Code
		wantPuts     int
		wantDropUser uuid.UUID
		wantKeepType string
	}{
		{
			name:     "AllUsers plus an explicit user",
			permID:   "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1",
			userID:   "1001",
			subjects: []client.TenableObject{{Type: subjectTypeAllUsers}, {Type: subjectTypeUser, UUID: aliceUUID}},
			wantCode: codes.FailedPrecondition,
		},
		{
			name:     "AllAdmins plus an explicit administrator",
			permID:   "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee2",
			userID:   "1001",
			subjects: []client.TenableObject{{Type: subjectTypeAllAdmins}, {Type: subjectTypeUser, UUID: aliceUUID}},
			wantCode: codes.FailedPrecondition,
		},
		{
			name:         "AllAdmins plus an explicit non-admin",
			permID:       "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee3",
			userID:       "1002",
			subjects:     []client.TenableObject{{Type: subjectTypeAllAdmins}, {Type: subjectTypeUser, UUID: bobUUID}},
			wantCode:     codes.OK,
			wantPuts:     1,
			wantDropUser: bobUUID,
			wantKeepType: subjectTypeAllAdmins,
		},
		{
			name:         "explicit user only",
			permID:       "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee4",
			userID:       "1002",
			subjects:     []client.TenableObject{{Type: subjectTypeUser, UUID: bobUUID}},
			wantCode:     codes.OK,
			wantPuts:     1,
			wantDropUser: bobUUID,
		},
		{
			name:     "AllUsers with no explicit subject",
			permID:   "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee5",
			userID:   "1001",
			subjects: []client.TenableObject{{Type: subjectTypeAllUsers}},
			wantCode: codes.FailedPrecondition,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			puts = 0
			putSubjects = nil
			perm = client.Permission{UUID: mustUUID(t, tc.permID), Name: tc.name, Actions: []string{"CanView"}, Subjects: tc.subjects}
			before := append([]client.TenableObject(nil), tc.subjects...)
			mu.Unlock()

			_, err := builder.Revoke(ctx, grantFor(tc.permID, tc.userID))
			if status.Code(err) != tc.wantCode {
				t.Fatalf("Revoke code = %s, err %v; want %s", status.Code(err), err, tc.wantCode)
			}
			mu.Lock()
			defer mu.Unlock()
			if puts != tc.wantPuts {
				t.Fatalf("permission updates = %d; want %d", puts, tc.wantPuts)
			}
			if tc.wantPuts == 0 && !sameSubjects(perm.Subjects, before) {
				t.Fatalf("subjects = %+v; want %+v", perm.Subjects, before)
			}
			if tc.wantDropUser != uuid.Nil && subjectHasUser(putSubjects, tc.wantDropUser) {
				t.Fatalf("update still contains user %s: %+v", tc.wantDropUser, putSubjects)
			}
			if tc.wantKeepType != "" && !subjectHasType(putSubjects, tc.wantKeepType) {
				t.Fatalf("update dropped %s: %+v", tc.wantKeepType, putSubjects)
			}
		})
	}
}

func sameSubjects(got, want []client.TenableObject) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i].Type != want[i].Type || got[i].UUID != want[i].UUID {
			return false
		}
	}
	return true
}

func subjectHasUser(subjects []client.TenableObject, id uuid.UUID) bool {
	for _, subject := range subjects {
		if subject.Type == subjectTypeUser && subject.UUID == id {
			return true
		}
	}
	return false
}

func subjectHasType(subjects []client.TenableObject, subjectType string) bool {
	for _, subject := range subjects {
		if subject.Type == subjectType {
			return true
		}
	}
	return false
}
