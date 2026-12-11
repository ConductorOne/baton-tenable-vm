package connector

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/types/entitlement"
	"github.com/conductorone/baton-sdk/pkg/types/grant"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-tenable-vm/pkg/client"
	"github.com/google/uuid"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	assignedEntitlement  = "assigned"
	subjectTypeUser      = "User"
	subjectTypeGroup     = "UserGroup"
	subjectTypeAllUsers  = "AllUsers"
	subjectTypeAllAdmins = "AllAdmins"

	adminUserPermissionLevel = 64
	adminRoleName            = "Administrator"
)

type permissionBuilder struct {
	client    *client.TenableVMClient
	connector *Connector
}

func (o *permissionBuilder) ResourceType(ctx context.Context) *v2.ResourceType {
	return permissionResourceType
}

func (o *permissionBuilder) List(ctx context.Context, parentResourceID *v2.ResourceId, _ rs.SyncOpAttrs) ([]*v2.Resource, *rs.SyncOpResults, error) {
	outputAnnos := annotations.New()

	permissions, annos, err := o.client.ListPermissions(ctx)
	outputAnnos.Merge(annos...)
	if err != nil {
		return nil, &rs.SyncOpResults{Annotations: outputAnnos}, fmt.Errorf("baton-tenable-vm: failed to load permissions: %w", err)
	}

	// Subjects only carry UUIDs while the synced user/group resource IDs are
	// numeric, so the whole user and group lists are needed to translate them.
	// Resolving here once per sync keeps Grants() free of API calls: the SDK
	// GET cache drops entries above BATON_HTTP_CACHE_MAX_SIZE (5MB by default),
	// so a per-permission lookup re-downloads the user list on large tenants.
	users, annos, err := o.client.GetUsers(ctx)
	outputAnnos.Merge(annos...)
	if err != nil {
		return nil, &rs.SyncOpResults{Annotations: outputAnnos}, fmt.Errorf("baton-tenable-vm: failed to load users: %w", err)
	}
	usersByUUID := make(map[string]client.User, len(users))
	for _, user := range users {
		usersByUUID[user.UUID] = user
	}

	groups, annos, err := o.client.GetGroups(ctx)
	outputAnnos.Merge(annos...)
	if err != nil {
		return nil, &rs.SyncOpResults{Annotations: outputAnnos}, fmt.Errorf("baton-tenable-vm: failed to load groups: %w", err)
	}
	groupsByUUID := make(map[string]string, len(groups))
	for _, group := range groups {
		groupsByUUID[group.UUID] = strconv.Itoa(group.ID)
	}

	var resources []*v2.Resource
	loggedSubjectTypes := map[string]struct{}{}
	for _, permission := range permissions {
		permissionResource, err := parseIntoPermissionResource(ctx, &permission, parentResourceID, usersByUUID, groupsByUUID, loggedSubjectTypes)
		if err != nil {
			return nil, &rs.SyncOpResults{Annotations: outputAnnos}, fmt.Errorf("baton-tenable-vm: failed to build permission %s: %w", permission.UUID, err)
		}
		resources = append(resources, permissionResource)
	}
	return resources, &rs.SyncOpResults{Annotations: outputAnnos}, nil
}

func (o *permissionBuilder) Entitlements(_ context.Context, resource *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Entitlement, *rs.SyncOpResults, error) {
	displayName := fmt.Sprintf("%s permission %s", resource.DisplayName, assignedEntitlement)
	description := fmt.Sprintf("Permission %s assigned to subject", resource.DisplayName)
	entitlements := []*v2.Entitlement{
		entitlement.NewAssignmentEntitlement(
			resource,
			assignedEntitlement,
			entitlement.WithGrantableTo(userResourceType, groupResourceType),
			entitlement.WithDescription(description),
			entitlement.WithDisplayName(displayName),
		),
	}

	return entitlements, &rs.SyncOpResults{}, nil
}

// Grants emits one grant per subject of the permission. List() already resolved
// the subject UUIDs into synced resource IDs and stored them on the resource, so
// this phase issues no API call at all.
func (o *permissionBuilder) Grants(_ context.Context, resource *v2.Resource, _ rs.SyncOpAttrs) ([]*v2.Grant, *rs.SyncOpResults, error) {
	var grants []*v2.Grant
	profile := resource.GetProfile()

	if userIDs, ok := rs.GetProfileStringValue(profile, fieldUserSubjectIDs); ok {
		for _, userID := range strings.Split(userIDs, profileListSeparator) {
			userResourceID := &v2.ResourceId{ResourceType: userResourceType.Id, Resource: userID}
			grants = append(grants, grant.NewGrant(resource, assignedEntitlement, userResourceID))
		}
	}

	if groupIDs, ok := rs.GetProfileStringValue(profile, fieldGroupSubjectIDs); ok {
		for _, groupID := range strings.Split(groupIDs, profileListSeparator) {
			groupResourceID := &v2.ResourceId{ResourceType: groupResourceType.Id, Resource: groupID}
			expandableMsg := &v2.GrantExpandable{
				EntitlementIds: []string{
					fmt.Sprintf("group:%s:member", groupID),
				},
			}
			grants = append(grants, grant.NewGrant(resource, assignedEntitlement, groupResourceID,
				grant.WithAnnotation(expandableMsg, &v2.GrantImmutable{})))
		}
	}

	if systemUserIDs, ok := rs.GetProfileStringValue(profile, fieldSystemUserSubjectIDs); ok {
		for _, userID := range strings.Split(systemUserIDs, profileListSeparator) {
			userResourceID := &v2.ResourceId{ResourceType: userResourceType.Id, Resource: userID}
			grants = append(grants, grant.NewGrant(resource, assignedEntitlement, userResourceID,
				grant.WithAnnotation(&v2.GrantImmutable{})))
		}
	}

	return grants, &rs.SyncOpResults{}, nil
}

// parseIntoPermissionResource stores the permission's subjects on its profile
// as synced resource IDs, expanding AllUsers and AllAdmins over usersByUUID.
// The expanded IDs are sorted because that expansion walks a map.
func parseIntoPermissionResource(
	ctx context.Context,
	permission *client.Permission,
	parentResourceID *v2.ResourceId,
	usersByUUID map[string]client.User,
	groupsByUUID map[string]string,
	loggedSubjectTypes map[string]struct{},
) (*v2.Resource, error) {
	l := ctxzap.Extract(ctx)
	actionList := strings.Join(permission.Actions, " ")
	profile := map[string]any{
		fieldName: permission.Name,
		fieldUUID: permission.UUID.String(),
		"actions": actionList,
	}

	var userIDs, groupIDs []string
	var allUsers, allAdmins bool
	for _, subject := range permission.Subjects {
		switch subject.Type {
		case subjectTypeUser:
			userID, err := getUserResourceId(subject.UUID.String(), usersByUUID)
			if err != nil {
				return nil, err
			}
			userIDs = append(userIDs, userID)
		case subjectTypeGroup:
			groupID, err := getGroupResourceId(subject.UUID.String(), groupsByUUID)
			if err != nil {
				return nil, err
			}
			groupIDs = append(groupIDs, groupID)
		case subjectTypeAllUsers:
			allUsers = true
		case subjectTypeAllAdmins:
			allAdmins = true
		default:
			if loggedSubjectTypes == nil {
				loggedSubjectTypes = map[string]struct{}{}
			}
			if _, seen := loggedSubjectTypes[subject.Type]; seen {
				continue
			}
			loggedSubjectTypes[subject.Type] = struct{}{}
			l.Warn("baton-tenable-vm: skipping permission subject of a type this connector does not model",
				zap.String("permission_uuid", permission.UUID.String()),
				zap.String("subject_type", subject.Type),
			)
		}
	}

	var systemUserIDs []string
	adminFound := false
	if allUsers || allAdmins {
		for _, user := range usersByUUID {
			isAdmin := allAdmins && isAdminUser(user)
			adminFound = adminFound || isAdmin
			if !allUsers && !isAdmin {
				continue
			}
			systemUserIDs = append(systemUserIDs, strconv.Itoa(user.ID))
		}
		userIDs = excludeIDs(userIDs, systemUserIDs)
	}
	slices.Sort(systemUserIDs)
	if allAdmins && !allUsers && !adminFound && len(usersByUUID) > 0 {
		l.Warn("baton-tenable-vm: AllAdmins subject matched no administrator, so its grants are omitted; "+
			"the API key needs the Administrator role to read the permission level and roles of each user",
			zap.String("permission_uuid", permission.UUID.String()),
		)
	}

	if len(userIDs) > 0 {
		profile[fieldUserSubjectIDs] = strings.Join(userIDs, profileListSeparator)
	}
	if len(groupIDs) > 0 {
		profile[fieldGroupSubjectIDs] = strings.Join(groupIDs, profileListSeparator)
	}
	if len(systemUserIDs) > 0 {
		profile[fieldSystemUserSubjectIDs] = strings.Join(systemUserIDs, profileListSeparator)
	}

	options := []rs.ResourceOption{
		rs.WithResourceProfile(profile),
	}
	if parentResourceID != nil {
		options = append(options, rs.WithParentResourceID(parentResourceID))
	}

	resource, err := rs.NewRoleResource(
		permission.Name,
		permissionResourceType,
		permission.UUID.String(),
		nil,
		options...,
	)

	if err != nil {
		return nil, err
	}

	return resource, nil
}

func (o *permissionBuilder) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) (
	annotations.Annotations, error,
) {
	if principal.Id.ResourceType != userResourceType.Id {
		return nil, fmt.Errorf("can not grant to resource type %s", principal.Id.ResourceType)
	}
	permissionUUID := entitlement.Resource.Id.Resource
	permission, err := o.client.GetPermissionDetails(ctx, permissionUUID)
	if err != nil {
		return nil, fmt.Errorf("failed to get permission details %w", err)
	}

	user, err := o.client.GetUserDetails(ctx, principal.Id.Resource)
	if err != nil {
		return nil, fmt.Errorf("error while performing grant, failed to get user details %w", err)
	}

	for _, subject := range permission.Subjects {
		if subject.UUID.String() == user.UUID {
			err = o.connector.reEnableUserIfNeeded(ctx, user, "permission")
			if err != nil {
				return nil, err
			}
			return annotations.New(&v2.GrantAlreadyExists{}), nil
		}
	}

	uuid, err := uuid.Parse(user.UUID)
	if err != nil {
		return nil, fmt.Errorf("error while parsing user uuid %w", err)
	}

	tenableSubject := client.TenableObject{
		Type: subjectTypeUser,
		Name: user.Name,
		UUID: uuid,
	}

	permission.Subjects = append(permission.Subjects, tenableSubject)
	err = o.client.UpdatePermission(ctx, permission)
	if err != nil {
		return nil, fmt.Errorf("failed to update permission %w", err)
	}

	err = o.connector.reEnableUserIfNeeded(ctx, user, "permission")
	if err != nil {
		return nil, err
	}

	return nil, nil
}

func (o *permissionBuilder) Revoke(ctx context.Context, grant *v2.Grant) (annotations.Annotations, error) {
	principal := grant.Principal
	if principal.Id.ResourceType != userResourceType.Id {
		return nil, fmt.Errorf("can not revoke grant for resource type %s", principal.Id.ResourceType)
	}
	permissionUUID := grant.Entitlement.Resource.Id.Resource
	permission, err := o.client.GetPermissionDetails(ctx, permissionUUID)
	if err != nil {
		return nil, fmt.Errorf("failed to get permission details %w", err)
	}

	user, err := o.client.GetUserDetails(ctx, principal.Id.Resource)
	if err != nil {
		return nil, fmt.Errorf("error while revoking grant, failed to get user details %w", err)
	}

	isGranted := false
	for _, subject := range permission.Subjects {
		if subject.UUID.String() == user.UUID {
			isGranted = true
		}
	}
	// Removing an explicit subject would leave this access in place.
	if coveredByContainerWideSubject(permission.Subjects, *user) {
		return nil, status.Errorf(codes.FailedPrecondition,
			"baton-tenable-vm: user %s holds permission %s through an AllUsers or AllAdmins subject, which cannot be revoked for one user; "+
				"change the permission's subjects in Tenable instead",
			principal.Id.Resource, permissionUUID)
	}
	if !isGranted {
		return annotations.New(&v2.GrantAlreadyRevoked{}), nil
	}

	uuid, err := uuid.Parse(user.UUID)
	if err != nil {
		return nil, fmt.Errorf("error while parsing user uuid %w", err)
	}

	permission.Subjects = slices.DeleteFunc(permission.Subjects, func(obj client.TenableObject) bool {
		return obj.UUID == uuid
	})

	err = o.client.UpdatePermission(ctx, permission)
	if err != nil {
		return nil, fmt.Errorf("failed to update permission %w", err)
	}

	return nil, nil
}

func isAdminUser(u client.User) bool {
	return u.Permissions == adminUserPermissionLevel ||
		slices.ContainsFunc(u.RbacRoles, func(r client.Role) bool {
			return r.Name == adminRoleName
		})
}

// coveredByContainerWideSubject reports access that remains after the user's own
// subject is removed. AllUsers covers every user. AllAdmins covers administrators.
func coveredByContainerWideSubject(subjects []client.TenableObject, user client.User) bool {
	for _, subject := range subjects {
		switch subject.Type {
		case subjectTypeAllUsers:
			return true
		case subjectTypeAllAdmins:
			if isAdminUser(user) {
				return true
			}
		}
	}
	return false
}

// excludeIDs drops ids the container-wide expansion already covers, so Grants emits one grant.
func excludeIDs(ids []string, drop []string) []string {
	if len(ids) == 0 || len(drop) == 0 {
		return ids
	}
	skip := make(map[string]struct{}, len(drop))
	for _, id := range drop {
		skip[id] = struct{}{}
	}
	kept := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := skip[id]; !ok {
			kept = append(kept, id)
		}
	}
	return kept
}

func newPermissionBuilder(cli *client.TenableVMClient, con *Connector) *permissionBuilder {
	return &permissionBuilder{
		client:    cli,
		connector: con,
	}
}
