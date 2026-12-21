package connector

import (
	"context"
	"fmt"
	"strconv"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/types/entitlement"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-tenable-vm/pkg/client"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
)

const (
	// Fixed, not a container_uuid read from the users, so the entitlement IDs
	// that permissions expand from do not depend on which user fields the key
	// can read.
	containerResourceID        = "tenable-vm"
	containerMemberEntitlement = "member"
	containerAdminEntitlement  = "admin"
)

type containerBuilder struct {
	client *client.TenableVMClient
}

func (o *containerBuilder) ResourceType(_ context.Context) *v2.ResourceType {
	return containerResourceType
}

func (o *containerBuilder) List(_ context.Context, parentResourceID *v2.ResourceId, _ rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	if parentResourceID != nil {
		return nil, &rs.SyncOpResults{}, nil
	}
	resource, err := rs.NewResource("Tenable VM container", containerResourceType, containerResourceID)
	if err != nil {
		return nil, &rs.SyncOpResults{}, fmt.Errorf("baton-tenable-vm: failed to build container resource: %w", err)
	}
	return []*v2.Resource{resource}, &rs.SyncOpResults{}, nil
}

func (o *containerBuilder) Entitlements(_ context.Context, resource *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	return []*v2.Entitlement{
		entitlement.NewAssignmentEntitlement(resource, containerMemberEntitlement,
			entitlement.WithGrantableTo(userResourceType),
			entitlement.WithAnnotation(&v2.EntitlementImmutable{}),
			entitlement.WithDisplayName("Container member"),
			entitlement.WithDescription("Every user of the Tenable VM container"),
		),
		entitlement.NewAssignmentEntitlement(resource, containerAdminEntitlement,
			entitlement.WithGrantableTo(userResourceType),
			entitlement.WithAnnotation(&v2.EntitlementImmutable{}),
			entitlement.WithDisplayName("Container administrator"),
			entitlement.WithDescription("Users of the Tenable VM container with the Administrator role"),
		),
	}, &rs.SyncOpResults{}, nil
}

// Grants emits no admin grants when the key cannot read users' permission
// level and roles.
func (o *containerBuilder) Grants(ctx context.Context, resource *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	outputAnnos := annotations.New()
	users, annos, err := o.client.GetUsers(ctx)
	outputAnnos.Merge(annos...)
	if err != nil {
		return nil, &rs.SyncOpResults{Annotations: outputAnnos}, fmt.Errorf("baton-tenable-vm: failed to load users: %w", err)
	}

	grants := make([]*v2.Grant, 0, len(users))
	admins := 0
	for _, user := range users {
		userResourceID := &v2.ResourceId{ResourceType: userResourceType.Id, Resource: strconv.Itoa(user.ID)}
		grants = append(grants, grant.NewGrant(resource, containerMemberEntitlement, userResourceID,
			grant.WithAnnotation(&v2.GrantImmutable{})))
		if isAdminUser(user) {
			admins++
			grants = append(grants, grant.NewGrant(resource, containerAdminEntitlement, userResourceID,
				grant.WithAnnotation(&v2.GrantImmutable{})))
		}
	}
	if admins == 0 && len(users) > 0 {
		ctxzap.Extract(ctx).Warn("baton-tenable-vm: no user was identified as an administrator, so permissions with an AllAdmins subject " +
			"sync without grants; generate the API key as a user with the Administrator role")
	}
	return grants, &rs.SyncOpResults{Annotations: outputAnnos}, nil
}

func containerEntitlementID(slug string) string {
	return fmt.Sprintf("%s:%s:%s", containerResourceType.Id, containerResourceID, slug)
}

func newContainerBuilder(cli *client.TenableVMClient) *containerBuilder {
	return &containerBuilder{client: cli}
}
