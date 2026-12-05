package setup

import "net"

type ListenerInputProblem uint8

const (
	ListenerInputValid ListenerInputProblem = iota
	ListenerBindInvalid
	ListenerIdentityInvalid
	ListenerPortInvalid
)

// ParseListenerInput is pure: bind is a local socket address, identity names
// the HTTPS endpoint/certificate. It does not discover routes or open files.
func ParseListenerInput(ip, serverIP string, port int) (net.IP, net.IP, ListenerInputProblem) {
	address := net.ParseIP(ip)
	if address == nil || (address.IsUnspecified() && ip != "0.0.0.0") {
		return nil, nil, ListenerBindInvalid
	}
	if port < 1 || port > 65535 {
		return nil, nil, ListenerPortInvalid
	}
	if serverIP == "" && !address.IsUnspecified() {
		serverIP = address.String()
	}
	identity := net.ParseIP(serverIP)
	if identity == nil || identity.IsUnspecified() || identity.IsMulticast() ||
		(address.IsUnspecified() && identity.To4() == nil) {
		return nil, nil, ListenerIdentityInvalid
	}
	return address, identity, ListenerInputValid
}
