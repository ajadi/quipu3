//go:build windows

package main

import (
	"errors"
	"github.com/ajadi/quipu3/internal/domain"
	"os"
	"strings"
)

type roleFailure struct {
	role  string
	cause error
}

func (e *roleFailure) Error() string { return "E_" + e.role + "_CHECK" }
func (e *roleFailure) Unwrap() error { return e.cause }
func inRole(role string, e error) error {
	var prior *roleFailure
	if errors.As(e, &prior) {
		return e
	}
	return &roleFailure{role: role, cause: e}
}
func reasonOf(e error) string {
	role := "APP"
	var labeled *roleFailure
	if errors.As(e, &labeled) {
		role = labeled.role
		e = labeled.cause
	}
	suffix := "CHECK"
	switch e.Error() {
	case "E_FOREIGN_APP", "E_FOREIGN_DATA":
		suffix = "FOREIGN"
	case "E_DATA_REBIND":
		return "E_DATA_BINDING"
	case "E_PATHS":
		return "E_PATHS"
	case "E_SERVER_PIN":
		return "E_SERVER_PIN"
	case "E_RECEIPT_CHANGED", "E_RECEIPT", "E_CONFIG_CHANGED", "E_CONFIG_BINDING", "E_FOREIGN_STAGE", "E_STAGE_CHANGED":
		suffix = "RECEIPT"
	case "E_RECEIPT_OWNER":
		suffix = "OWNER"
	case "E_RECEIPT_ACL":
		suffix = "DACL"
	case "E_PATH":
		suffix = "COMPONENT"
	}
	var d *domain.Error
	if errors.As(e, &d) && d.Code == "not_available" && strings.HasPrefix(d.Message, "store path ") {
		const sep = " is not privately owned by this OS user: "
		if at := strings.LastIndex(d.Message, sep); at >= 0 {
			// Exact final reasons only; never search the supplied path for keywords.
			switch d.Message[at+len(sep):] {
			case "a parent directory is not protected from other users":
				suffix = "PARENT"
			case "it belongs to another OS principal":
				suffix = "OWNER"
			case "other users can modify, delete or change access to it":
				suffix = "DACL"
			case "files created in it would inherit access for other users":
				suffix = "INHERITANCE"
			case "its volume does not enforce access control", "the volume root cannot be opened", "it is not on its drive's volume", "its final path is not the requested local path", "it is not on a fixed local volume", "it is on a network drive, not a local volume", "it is on a removable drive, not a fixed local volume", "it is not a local drive-letter path":
				suffix = "VOLUME"
			case "it cannot be opened without following reparse points", "it cannot be inspected", "it does not exist", "its ownership is unavailable", "its absolute path is unavailable", "its private access control cannot be prepared", "its file identity is unavailable":
				suffix = "COMPONENT"
			case "it is a reparse point", "it has more than one hard link", "it is not a directory", "it is not a regular file", "it is being deleted":
				suffix = "FILE"
			}
		}
	}
	if errors.Is(e, os.ErrPermission) {
		suffix = "ACCESS"
	}
	return allowedDiagnostic("E_" + role + "_" + suffix)
}
func allowedDiagnostic(s string) string {
	const known = "|E_APP_CHECK|E_DATA_CHECK|E_APP_FOREIGN|E_DATA_FOREIGN|E_DATA_BINDING|E_PATHS|E_APP_RECEIPT|E_DATA_RECEIPT|E_APP_OWNER|E_DATA_OWNER|E_APP_DACL|E_DATA_DACL|E_APP_PARENT|E_DATA_PARENT|E_APP_INHERITANCE|E_DATA_INHERITANCE|E_APP_VOLUME|E_DATA_VOLUME|E_APP_COMPONENT|E_DATA_COMPONENT|E_APP_FILE|E_DATA_FILE|E_APP_ACCESS|E_DATA_ACCESS|E_INCOMPLETE|E_PATH|E_RESULT|E_BUSY|E_ARGUMENT|E_SERVER_PIN|E_RECEIPT|E_LISTENER_CONFIG|E_CONFIG|E_COMMIT|E_LAUNCH|E_APP|"
	if s != "" && strings.Contains(known, "|"+s+"|") {
		return s
	}
	return "E_APP_CHECK"
}
func writeFailure(path, code string) {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return
	}
	defer f.Close()
	_, e = f.Write(wide("[result]\r\nstatus=ERROR\r\nreason=" + allowedDiagnostic(code) + "\r\n"))
	if e == nil {
		f.Sync()
	}
}
