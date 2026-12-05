package domain

import (
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	EpisodeVersion         = 1
	MaxEpisodeEntries      = 256
	MaxEpisodeSources      = 128
	MaxEpisodeEntrySources = 16
	MaxEpisodeMemberships  = 16
	MaxEpisodeParticipants = 16
	MaxEpisodeHeaderBytes  = 16 << 10
	MaxEpisodeEntryBytes   = 16 << 10
	MaxEpisodeBytes        = 1 << 20
	MaxEpisodePageEntries  = 32
	MaxEpisodePageBytes    = 64 << 10
	MaxEpisodesPerCreator  = 10000
	MaxEpisodesPerStore    = 100000
)

// EpisodeReference names immutable retained Evidence, never an Assertion head.
type EpisodeReference struct {
	EvidenceID string `json:"evidence_id"`
	Version    int    `json:"version"`
}

// EpisodeClaim is a reported interpretation, not verified causality or truth.
type EpisodeClaim struct {
	State   string             `json:"state"`
	Text    string             `json:"text,omitempty"`
	Sources []EpisodeReference `json:"sources"`
}

type EpisodeHeader struct {
	Project          string             `json:"project"`
	TaskID           string             `json:"task_id,omitempty"`
	Boundary         string             `json:"boundary"` // declared or ambiguous; never inferred by time
	ParticipantState string             `json:"participant_state"`
	Participants     []string           `json:"participants"`
	Conditions       EpisodeClaim       `json:"conditions"`
	Sources          []EpisodeReference `json:"sources"`
	ValidFrom        *time.Time         `json:"valid_from,omitempty"`
	ValidUntil       *time.Time         `json:"valid_until,omitempty"`
}

type EpisodeEntry struct {
	EntryID       string             `json:"entry_id"`
	Role          string             `json:"role"` // caller-declared event, action or result
	SessionID     string             `json:"session_id,omitempty"`
	CorrelationID string             `json:"correlation_id,omitempty"`
	OccurredAt    *time.Time         `json:"occurred_at,omitempty"`
	Description   string             `json:"description,omitempty"`
	Sources       []EpisodeReference `json:"sources"`
	Cause         EpisodeClaim       `json:"cause"`
	Outcome       EpisodeClaim       `json:"outcome"`
}

type EpisodeCreate struct {
	Version     int           `json:"version"`
	EpisodeID   string        `json:"episode_id"`
	CommandID   string        `json:"command_id"`
	Memberships []string      `json:"memberships"`
	Header      EpisodeHeader `json:"header"`
}

type EpisodeAppend struct {
	Version          int          `json:"version"`
	EpisodeID        string       `json:"episode_id"`
	CommandID        string       `json:"command_id"`
	ExpectedRevision int          `json:"expected_revision"`
	Entry            EpisodeEntry `json:"entry"`
}

type EpisodeReceipt struct {
	Version    int       `json:"version"`
	EpisodeID  string    `json:"episode_id"`
	Revision   int       `json:"revision"`
	Sequence   int       `json:"sequence"`
	RecordedAt time.Time `json:"recorded_at"`
}

// The head revision fences every page. Appending invalidates later coordinates.
type EpisodeQuery struct {
	Version          int    `json:"version"`
	EpisodeID        string `json:"episode_id"`
	ExpectedRevision int    `json:"expected_revision"`
	AfterSequence    int    `json:"after_sequence"`
	Limit            int    `json:"limit"`
}

type EpisodeEntryView struct {
	Sequence   int          `json:"sequence"`
	Revision   int          `json:"revision"`
	RecordedAt time.Time    `json:"recorded_at"`
	Entry      EpisodeEntry `json:"entry"`
}

type EpisodePage struct {
	Version           int                `json:"version"`
	EpisodeID         string             `json:"episode_id"`
	Revision          int                `json:"revision"`
	RecordedAt        time.Time          `json:"recorded_at"`
	TaskState         string             `json:"task_state"`
	Memberships       []string           `json:"memberships"`
	Header            EpisodeHeader      `json:"header"`
	EntryCount        int                `json:"entry_count"`
	SourceCount       int                `json:"source_count"`
	Entries           []EpisodeEntryView `json:"entries"`
	NextAfterSequence int                `json:"next_after_sequence"`
	Complete          bool               `json:"complete"`
}

func episodeIdentifier(value string, optional bool) bool {
	if value == "" {
		return optional
	}
	if len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:-", r)) {
			return false
		}
	}
	return true
}

func episodeLabel(value string) bool {
	if !validText(value, 512) || strings.TrimSpace(value) != value || value == "" {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func episodeScope(value string) bool {
	family, local, ok := strings.Cut(value, ":")
	return ok && slices.Contains([]string{"user", "project", "domain"}, family) && episodeLabel(local) && !strings.Contains(local, ":") && len(value) <= 512
}

func episodeReferences(refs []EpisodeReference) ([]EpisodeReference, error) {
	if len(refs) < 1 || len(refs) > MaxEpisodeEntrySources {
		return nil, Invalid("episode requires 1..16 exact Evidence references")
	}
	out := slices.Clone(refs)
	slices.SortFunc(out, func(a, b EpisodeReference) int { return strings.Compare(a.EvidenceID, b.EvidenceID) })
	for i, ref := range out {
		if ValidateID(ref.EvidenceID) != nil || ref.Version != 1 || i > 0 && out[i-1].EvidenceID == ref.EvidenceID {
			return nil, Invalid("invalid or duplicate episode Evidence reference")
		}
	}
	return out, nil
}

func episodeClaim(claim EpisodeClaim, roots []EpisodeReference) (EpisodeClaim, error) {
	if claim.State == "" {
		claim.State = "unknown"
	}
	if claim.State == "unknown" {
		if claim.Text != "" || len(claim.Sources) != 0 {
			return claim, Invalid("unknown episode claim cannot contain reported content")
		}
		claim.Sources = []EpisodeReference{}
		return claim, nil
	}
	if claim.State != "reported" || !validText(claim.Text, 2048) || strings.TrimSpace(claim.Text) == "" {
		return claim, Invalid("episode claims must be unknown or bounded Evidence-backed reports")
	}
	refs, err := episodeReferences(claim.Sources)
	if err != nil {
		return claim, err
	}
	for _, ref := range refs {
		if !slices.Contains(roots, ref) {
			return claim, Invalid("episode claim source is outside its containing entry or header")
		}
	}
	claim.Sources = refs
	return claim, nil
}

func episodeTime(value *time.Time) (*time.Time, error) {
	if value == nil {
		return nil, nil
	}
	at := value.UTC().Truncate(time.Microsecond)
	if at.IsZero() || at.Year() < 1 || at.Year() > 9999 {
		return nil, Invalid("episode time is outside the supported UTC range")
	}
	return &at, nil
}

func NormalizeEpisodeCreate(r EpisodeCreate) (EpisodeCreate, error) {
	bad := func() (EpisodeCreate, error) { return r, Invalid("invalid episode creation") }
	if r.Version != EpisodeVersion || ValidateID(r.EpisodeID) != nil || ValidateID(r.CommandID) != nil || !strings.HasPrefix(r.Header.Project, "project:") || !episodeScope(r.Header.Project) || !episodeIdentifier(r.Header.TaskID, true) || !slices.Contains([]string{"declared", "ambiguous"}, r.Header.Boundary) {
		return bad()
	}
	if len(r.Memberships) < 1 || len(r.Memberships) > MaxEpisodeMemberships || !slices.Contains(r.Memberships, r.Header.Project) {
		return bad()
	}
	r.Memberships = slices.Clone(r.Memberships)
	slices.Sort(r.Memberships)
	for i, scope := range r.Memberships {
		if !episodeScope(scope) || i > 0 && r.Memberships[i-1] == scope {
			return bad()
		}
	}
	if r.Header.ParticipantState == "" {
		r.Header.ParticipantState = "unknown"
	}
	if !slices.Contains([]string{"unknown", "declared"}, r.Header.ParticipantState) || len(r.Header.Participants) > MaxEpisodeParticipants || (r.Header.ParticipantState == "unknown") != (len(r.Header.Participants) == 0) {
		return bad()
	}
	r.Header.Participants = append([]string{}, r.Header.Participants...)
	slices.Sort(r.Header.Participants)
	for i, participant := range r.Header.Participants {
		if !episodeLabel(participant) || len(participant) > 128 || i > 0 && r.Header.Participants[i-1] == participant {
			return bad()
		}
	}
	var err error
	r.Header.Sources, err = episodeReferences(r.Header.Sources)
	if err != nil {
		return r, err
	}
	for _, ref := range r.Header.Sources {
		if ref.EvidenceID == r.EpisodeID {
			return bad()
		}
	}
	r.Header.Conditions, err = episodeClaim(r.Header.Conditions, r.Header.Sources)
	if err != nil {
		return r, err
	}
	r.Header.ValidFrom, err = episodeTime(r.Header.ValidFrom)
	if err != nil {
		return r, err
	}
	r.Header.ValidUntil, err = episodeTime(r.Header.ValidUntil)
	if err != nil {
		return r, err
	}
	if r.Header.ValidFrom != nil && r.Header.ValidUntil != nil && !r.Header.ValidFrom.Before(*r.Header.ValidUntil) {
		return bad()
	}
	raw, err := json.Marshal(r.Header)
	if err != nil || len(raw) > MaxEpisodeHeaderBytes {
		return bad()
	}
	return r, nil
}

func NormalizeEpisodeAppend(r EpisodeAppend) (EpisodeAppend, error) {
	bad := func() (EpisodeAppend, error) { return r, Invalid("invalid episode append") }
	if r.Version != EpisodeVersion || ValidateID(r.EpisodeID) != nil || ValidateID(r.CommandID) != nil || ValidateID(r.Entry.EntryID) != nil || r.ExpectedRevision < 1 || r.ExpectedRevision > MaxEpisodeEntries+1 || !slices.Contains([]string{"event", "action", "result"}, r.Entry.Role) || !episodeIdentifier(r.Entry.SessionID, true) || !episodeIdentifier(r.Entry.CorrelationID, true) || !validText(r.Entry.Description, 8192) {
		return bad()
	}
	var err error
	r.Entry.Sources, err = episodeReferences(r.Entry.Sources)
	if err != nil {
		return r, err
	}
	for _, ref := range r.Entry.Sources {
		if ref.EvidenceID == r.EpisodeID {
			return bad()
		}
	}
	r.Entry.Cause, err = episodeClaim(r.Entry.Cause, r.Entry.Sources)
	if err != nil {
		return r, err
	}
	r.Entry.Outcome, err = episodeClaim(r.Entry.Outcome, r.Entry.Sources)
	if err != nil {
		return r, err
	}
	r.Entry.OccurredAt, err = episodeTime(r.Entry.OccurredAt)
	if err != nil {
		return r, err
	}
	raw, err := json.Marshal(r.Entry)
	if err != nil || len(raw) > MaxEpisodeEntryBytes {
		return bad()
	}
	return r, nil
}

func NormalizeEpisodeQuery(q EpisodeQuery) (EpisodeQuery, error) {
	if q.Version != EpisodeVersion || ValidateID(q.EpisodeID) != nil || q.ExpectedRevision < 0 || q.ExpectedRevision > MaxEpisodeEntries+1 || q.AfterSequence < 0 || q.AfterSequence > MaxEpisodeEntries || q.AfterSequence > 0 && q.ExpectedRevision == 0 || q.Limit < 0 || q.Limit > MaxEpisodePageEntries {
		return q, Invalid("invalid episode page coordinates")
	}
	if q.Limit == 0 {
		q.Limit = MaxEpisodePageEntries
	}
	return q, nil
}
