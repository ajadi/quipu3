//go:build windows

package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/ajadi/quipu3/server/remoteconn"
	"github.com/ajadi/quipu3/server/setup"
)

// Exit-only validation is dispatched before app/data, locks or result files.
// Three positional values avoid Go flag.Int's octal interpretation of 0100.
func validateListenerArgs(args []string) int {
	if len(args) != 3 {
		return 23
	}
	if len(args[2]) == 0 || len(args[2]) > 5 {
		return 22
	}
	for _, r := range args[2] {
		if r < '0' || r > '9' {
			return 22
		}
	}
	port, err := strconv.Atoi(args[2])
	if err != nil {
		return 22
	}
	_, _, problem := setup.ParseListenerInput(args[0], args[1], port)
	switch problem {
	case setup.ListenerInputValid:
		return 0
	case setup.ListenerBindInvalid:
		return 20
	case setup.ListenerIdentityInvalid:
		return 21
	case setup.ListenerPortInvalid:
		return 22
	default:
		return 23
	}
}

type listenerChoice struct{ IP, Name string }

func safeInterfaceLabel(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || strings.ContainsRune("=[];#", r) {
			return ' '
		}
		return r
	}, name)
	name = strings.Join(strings.Fields(name), " ")
	runes := []rune(name)
	if len(runes) > 40 {
		name = string(runes[:40])
	}
	if name == "" {
		name = "Network adapter"
	}
	return name
}

func boundedListenerChoices(input []listenerChoice, complete bool) ([]listenerChoice, bool) {
	var rows []listenerChoice
	for _, row := range input {
		ip := net.ParseIP(row.IP)
		if ip == nil || ip.To4() == nil || (!ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast()) || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		rows = append(rows, listenerChoice{ip.String(), safeInterfaceLabel(row.Name)})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].IP == rows[j].IP {
			return rows[i].Name < rows[j].Name
		}
		return rows[i].IP < rows[j].IP
	})
	unique := rows[:0]
	for _, row := range rows {
		if len(unique) == 0 || unique[len(unique)-1].IP != row.IP {
			unique = append(unique, row)
		}
	}
	if len(unique) > 32 {
		unique = unique[:32]
		complete = false
	}
	return unique, complete
}

func collectListenerChoices() ([]listenerChoice, bool, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, false, err
	}
	var rows []listenerChoice
	complete := true
	for i, item := range interfaces {
		if i >= 128 {
			complete = false
			break
		}
		if item.Flags&net.FlagUp == 0 || item.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, e := item.Addrs()
		if e != nil {
			complete = false
			continue
		}
		for _, a := range addresses {
			ip, _, e := net.ParseCIDR(a.String())
			if e != nil {
				continue
			}
			rows = append(rows, listenerChoice{ip.String(), item.Name})
			if len(rows) >= 512 {
				complete = false
				break
			}
		}
		if len(rows) >= 512 {
			break
		}
	}
	rows, complete = boundedListenerChoices(rows, complete)
	return rows, complete, nil
}

func listListenerAddresses(args []string) int {
	if len(args) != 1 || !filepath.IsAbs(args[0]) {
		return 23
	}
	path, temp := filepath.Clean(args[0]), filepath.Clean(os.TempDir())
	if !inside(path, temp) {
		return 23
	}
	if i, err := os.Lstat(filepath.Dir(path)); err != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 {
		return 24
	}
	rows, complete, err := collectListenerChoices()
	if err != nil {
		return 24
	}
	text := fmt.Sprintf("[addresses]\r\nschema=quipu-listener-addresses/v1\r\ncount=%d\r\ncomplete=%d\r\n", len(rows), map[bool]int{false: 0, true: 1}[complete])
	for i, row := range rows {
		text += fmt.Sprintf("ip%d=%s\r\nname%d=%s\r\n", i, row.IP, i, row.Name)
	}
	if len(text) > 16384 || remoteconn.PrivateWrite(path, wide(text)) != nil {
		return 24
	}
	return 0
}

// Ephemeral adapter metadata uses a bounded ASCII pipe, not a store/private-file
// boundary. UTF-16 code units keep display labels independent of console ACP.
func listenerAddressWire(rows []listenerChoice, complete bool) (string, bool) {
	if len(rows) > 32 {
		return "", false
	}
	var b strings.Builder
	fmt.Fprintf(&b, "quipu-listener-addresses/v2\r\n%d\r\n%d\r\n", map[bool]int{false: 0, true: 1}[complete], len(rows))
	for _, row := range rows {
		ip := net.ParseIP(row.IP)
		if ip == nil || ip.To4() == nil || ip.IsUnspecified() || ip.IsLoopback() || (!ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast()) {
			return "", false
		}
		b.WriteString(ip.String() + "|")
		for _, unit := range utf16.Encode([]rune(safeInterfaceLabel(row.Name))) {
			fmt.Fprintf(&b, "%04X", unit)
		}
		b.WriteString("\r\n")
	}
	if b.Len() > 16384 {
		return "", false
	}
	return b.String(), true
}

func writeListenerAddresses(args []string, out io.Writer) int {
	if len(args) != 0 {
		return 23
	}
	rows, complete, err := collectListenerChoices()
	if err != nil {
		return 31
	}
	wire, ok := listenerAddressWire(rows, complete)
	if !ok {
		return 33
	}
	n, err := io.WriteString(out, wire)
	if err != nil || n != len(wire) {
		return 32
	}
	return 0
}
