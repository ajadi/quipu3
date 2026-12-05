//go:build !windows

package clientsetup

// SoloRegister configures a selected native Windows client.
func SoloRegister(kind, bridge string, args []string, instructions string) (string, error) {
	return "error", fail("E_CLIENT_PLATFORM_NOT_QUALIFIED")
}
