//go:build windows

package winservice

import (
	"context"
	"io"
	"os"

	"github.com/ajadi/quipu3/internal/domain"
)

// .11 used a separate operation UUID for its private journal, but the service
// published an immutable, service-owned handoff at this exact grant UUID. The
// operator is read-only there. Verify both native file bindings without opening
// or parsing the credential contents. The startup caller has already verified
// the installation's connection.json, Core, service SID and operator SID.
func (a *operatorAccess) exportedReportedGrant(id string) (bool, error) {
	if domain.ValidateID(id) != nil {
		return false, serviceError("E_SERVICE_NOTE_BINDING")
	}
	for _, path := range []string{a.packagePath(id), a.certPath(id)} {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return false, nil
		}
		f, err := openCheckedPath(path, false, false, a.plan.ServiceSID, a.plan.OperatorSID)
		if err != nil {
			return false, serviceError("E_SERVICE_NOTE_BINDING")
		}
		info, err := f.File().Stat()
		f.Close()
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 65536 {
			return false, serviceError("E_SERVICE_NOTE_BINDING")
		}
	}
	return true, nil
}

type noteBacklogControl struct {
	io.Closer
	stop context.CancelFunc
	done chan struct{}
}

func (c *noteBacklogControl) Close() error {
	c.stop()
	err := c.Closer.Close()
	<-c.done
	return err
}

func (a *operatorAccess) finishOlderNotes(ctx context.Context, channel io.Closer, stopServing context.CancelCauseFunc) io.Closer {
	work, cancel := context.WithCancel(ctx)
	control := &noteBacklogControl{Closer: channel, stop: cancel, done: make(chan struct{})}
	go func() {
		defer close(control.done)
		if err := a.owner.Service.FinishOlderReportedNotes(work, a.owner.Project, a.exportedReportedGrant); err != nil && work.Err() == nil {
			stopServing(serviceError("E_SERVICE_NOTE_BACKLOG"))
		}
	}()
	return control
}
