package cli

import (
	"context"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
)

// ServerOwner is trusted, local-only composition for the separately built
// server module. The Solo executable has no grant-management command or import
// of that module. Callers close Store when their offline operation finishes.
type ServerOwner struct {
	Store   *store.Store
	Service *api.AuthorizedService
	Project string
}

func OpenServerOwner(ctx context.Context, project, database string, bootstrap bool) (_ *ServerOwner, err error) {
	loc, err := resolve(project, "project", database, false)
	if err != nil {
		return nil, err
	}
	if loc.connection.Mode != "local" || loc.newConfig != nil {
		return nil, domain.NotAvailable("server owner requires an initialized local Core")
	}
	// Validate the private lock root before opening the Core or using a lease.
	db, err := store.OpenLocalOwnedForBinding(ctx, loc.dbPath, loc.connection.CoreID, loc.scope.ProjectID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = db.Close()
		}
	}()
	if loc.connection.CoreID != db.Identity() {
		return nil, domain.Invalid("server project and Core identity do not match")
	}
	if _, err = api.New(db, nil).Discover(ctx, api.DiscoveryRequest{CoreID: loc.connection.CoreID, ProjectID: loc.scope.ProjectID}); err != nil {
		return nil, err
	}
	principal, err := store.LocalPrincipal()
	if err != nil {
		return nil, err
	}
	service, err := api.NewAuthorized(db, localOwner{principal: principal, store: db}, nil)
	if err != nil {
		return nil, err
	}
	if bootstrap {
		if err = bootstrapOwner(ctx, db, service, principal); err != nil {
			return nil, err
		}
	}
	return &ServerOwner{Store: db, Service: service, Project: "project:" + loc.scope.ProjectID}, nil
}
