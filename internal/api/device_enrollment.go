package api

import (
	"context"
	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"time"
)

type deviceRepository interface {
	ListDevices(context.Context, string, string, string) ([]clientgrant.DeviceInfo, error)
	RevokeDevice(context.Context, string, string, string, time.Time, scopepolicy.Admission) error
}

func (s *AuthorizedService) ListDevices(ctx context.Context, project, after string) ([]clientgrant.DeviceInfo, error) {
	owner, repo, err := s.clientGrantOwner(ctx)
	if err != nil {
		return nil, err
	}
	devices, ok := repo.(deviceRepository)
	if !ok {
		return nil, domain.NotAvailable("device grants unavailable")
	}
	return devices.ListDevices(ctx, owner, project, after)
}

func (s *AuthorizedService) RevokeDevice(ctx context.Context, project, id string) error {
	owner, repo, err := s.clientGrantOwner(ctx)
	if err != nil {
		return err
	}
	devices, ok := repo.(deviceRepository)
	if !ok {
		return domain.NotAvailable("device grants unavailable")
	}
	if err = s.admit(ctx, map[string]string{"owner": owner, "project": project, "device_grant_id": id}); err != nil {
		return err
	}
	return devices.RevokeDevice(ctx, owner, project, id, time.Now().UTC(), s.admitFinal)
}
