package domain

// SupersessionCaptureVersion identifies the opt-in capture guarantee, separately
// from the unchanged version of the explicit replacement command.
const SupersessionCaptureVersion = 1

// SupersessionCaptureReceipt contains no historical body or authority token.
type SupersessionCaptureReceipt struct {
	Version      int                 `json:"version"`
	Supersession SupersessionReceipt `json:"supersession"`
}
