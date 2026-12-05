package store

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// The sink consumes synchronously, honors context/lease and never reenters this
// Store or retains the buffer. All roots, including off-page roots, fence it.
func (s *Store) DeliverEpisode(ctx context.Context, principal string, selector *scopepolicy.Selector, query domain.EpisodeQuery, sink func([]byte) error) error {
	query, err := domain.NormalizeEpisodeQuery(query)
	if err != nil {
		return err
	}
	if sink == nil {
		return domain.Invalid("an episode publication sink is required")
	}
	if _, err = episodeRequestFingerprint(principal, selector, "get", query); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	s.authority.RLock()
	defer s.authority.RUnlock()
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return err
	}
	defer transaction.close()
	m, err := loadEpisodeMetadata(ctx, transaction.tx, query.EpisodeID)
	if err != nil {
		return err
	}
	access, err := s.episodeAuthority(ctx, transaction.tx, principal, selector, m, "get")
	if err != nil {
		return err
	}
	work, err := transaction.arm(access.expires)
	if err != nil {
		return err
	}
	if query.ExpectedRevision != 0 && query.ExpectedRevision != m.revision || query.AfterSequence > m.entries {
		return domain.Fail("conflict", "episode page revision changed")
	}
	page := domain.EpisodePage{Version: 1, EpisodeID: m.id, Revision: m.revision, RecordedAt: time.UnixMicro(m.recorded).UTC(), TaskState: "unknown", EntryCount: m.entries, SourceCount: m.sources, Entries: []domain.EpisodeEntryView{}}
	if err = json.Unmarshal([]byte(m.memberships), &page.Memberships); err != nil {
		return episodeNotFound()
	}
	var rawHeader string
	if err = transaction.tx.QueryRowContext(work, "SELECT header FROM episodes WHERE episode_id=?", m.id).Scan(&rawHeader); err != nil {
		return err
	}
	if len(rawHeader) > domain.MaxEpisodeHeaderBytes || json.Unmarshal([]byte(rawHeader), &page.Header) != nil {
		return episodeNotFound()
	}
	canonical, err := domain.NormalizeEpisodeCreate(domain.EpisodeCreate{Version: 1, EpisodeID: m.id, CommandID: m.id, Memberships: page.Memberships, Header: page.Header})
	if err != nil {
		return episodeNotFound()
	}
	headerBytes, _ := json.Marshal(canonical.Header)
	if string(headerBytes) != rawHeader {
		return episodeNotFound()
	}
	page.Header = canonical.Header
	for _, ref := range page.Header.Sources {
		if !slices.Contains(m.roots, ref) {
			return episodeNotFound()
		}
	}
	if page.Header.TaskID != "" {
		page.TaskState = "declared"
	}
	rows, err := transaction.tx.QueryContext(work, "SELECT sequence,entry,recorded_at FROM episode_entries WHERE episode_id=? AND sequence>? ORDER BY sequence LIMIT ?", m.id, query.AfterSequence, query.Limit)
	if err != nil {
		return err
	}
	for rows.Next() {
		var view domain.EpisodeEntryView
		var raw string
		var recorded int64
		if err = rows.Scan(&view.Sequence, &raw, &recorded); err != nil {
			rows.Close()
			return err
		}
		if view.Sequence != query.AfterSequence+len(page.Entries)+1 || len(raw) > domain.MaxEpisodeEntryBytes || json.Unmarshal([]byte(raw), &view.Entry) != nil {
			rows.Close()
			return episodeNotFound()
		}
		normalized, err := domain.NormalizeEpisodeAppend(domain.EpisodeAppend{Version: 1, EpisodeID: m.id, CommandID: m.id, ExpectedRevision: view.Sequence, Entry: view.Entry})
		if err != nil {
			rows.Close()
			return episodeNotFound()
		}
		entryBytes, _ := json.Marshal(normalized.Entry)
		if string(entryBytes) != raw {
			rows.Close()
			return episodeNotFound()
		}
		for _, ref := range normalized.Entry.Sources {
			if !slices.Contains(m.roots, ref) {
				rows.Close()
				return episodeNotFound()
			}
		}
		view.Entry, view.Revision, view.RecordedAt = normalized.Entry, view.Sequence+1, time.UnixMicro(recorded).UTC()
		page.Entries = append(page.Entries, view)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	page.NextAfterSequence = query.AfterSequence + len(page.Entries)
	page.Complete = page.NextAfterSequence == m.entries
	if !page.Complete && len(page.Entries) == 0 {
		return episodeNotFound()
	}
	payload, err := json.Marshal(page)
	if err != nil {
		return err
	}
	if len(payload) > domain.MaxEpisodePageBytes {
		return episodeSaturated()
	}
	if err = episodeFault("before_publish"); err != nil {
		return err
	}
	if err = access.currentUsing(work, transaction.tx); err != nil {
		return transaction.contextError(err)
	}
	if err = transaction.close(); err != nil {
		return err
	}
	if err = access.currentUsing(transaction.parent, s.db); err != nil {
		return transaction.contextError(err)
	}
	if err = transaction.check(); err != nil {
		return err
	}
	if err = sink(payload); err != nil {
		return err
	}
	return transaction.check()
}
