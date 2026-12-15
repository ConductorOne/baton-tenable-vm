package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-tenable-vm/pkg/client"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// A key that cannot read users' permission level and roles still syncs: every
// user gets member, nobody gets admin, and the cause is logged once.
func TestContainerGrants_KeyWithoutAdminFields(t *testing.T) {
	for _, tc := range []struct {
		name      string
		users     []map[string]any
		wantAdmin int
		wantWarns int
	}{
		{
			name: "administrator key",
			users: []map[string]any{
				{"id": 1001, "uuid": testUserUUID, "permissions": 64},
				{"id": 1002, "uuid": testUser2UUID, "permissions": 16},
			},
			wantAdmin: 1,
		},
		{
			name: "limited key",
			users: []map[string]any{
				{"id": 1001, "uuid": testUserUUID, "username": "alice", "email": "alice@example.com"},
				{"id": 1002, "uuid": testUser2UUID, "username": "bob", "email": "bob@example.com"},
			},
			wantWarns: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"users": tc.users})
			}))
			t.Cleanup(srv.Close)

			var buf bytes.Buffer
			logger := zap.New(zapcore.NewCore(zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()), zapcore.AddSync(&buf), zapcore.WarnLevel))
			ctx := ctxzap.ToContext(context.Background(), logger)
			cli, err := client.NewClient(ctx, "ak", "sk", srv.URL)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			b := newContainerBuilder(cli)
			resources, _, err := b.List(ctx, nil, rs.SyncOpAttrs{})
			if err != nil || len(resources) != 1 {
				t.Fatalf("List = %d resources, err %v; want 1", len(resources), err)
			}
			grants, _, err := b.Grants(ctx, resources[0], rs.SyncOpAttrs{})
			if err != nil {
				t.Fatalf("Grants: %v", err)
			}
			members, admins := 0, 0
			for _, g := range grants {
				switch g.GetEntitlement().GetId() {
				case containerEntitlementID(containerMemberEntitlement):
					members++
				case containerEntitlementID(containerAdminEntitlement):
					admins++
				}
			}
			warns := strings.Count(buf.String(), "no user was identified as an administrator")
			if members != len(tc.users) || admins != tc.wantAdmin || warns != tc.wantWarns {
				t.Errorf("members = %d, admins = %d, warns = %d; want %d, %d, %d", members, admins, warns, len(tc.users), tc.wantAdmin, tc.wantWarns)
			}
		})
	}
}
