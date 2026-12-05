// Package tunstate owns the machine-wide TUN recovery journal and the
// per-session files used by the Windows helper. Real Windows 7 SP1 testing is
// still required: route metrics and interface classifications vary by driver,
// and registry-backed DNS plus WeakHostSend restoration have races with other
// network software that Wine cannot validate.
package tunstate

import (
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	journalVersion  = 1
	maxJournalBytes = 8192

	ipv4Family = uint16(2)
	ipv6Family = uint16(23)
)

var (
	ErrUnsupported  = errors.New("machine-wide TUN state is available only on Windows")
	errUnsafeEgress = errors.New("no single known physical egress interface is safe to use")
)

// Run describes a protected, unique staging directory and the fixed adapter
// and egress interface names to pass to the approved Xray helper.
type Run struct {
	Dir       string
	Adapter   string
	Interface string
}

type guidValue struct {
	Data1 uint32  `json:"data1"`
	Data2 uint16  `json:"data2"`
	Data3 uint16  `json:"data3"`
	Data4 [8]byte `json:"data4"`
}

type familySnapshot struct {
	Family       uint16 `json:"family"`
	WeakHostSend bool   `json:"weak_host_send"`
}

type journal struct {
	Version    uint32           `json:"version"`
	RunDir     string           `json:"run_dir"`
	Adapter    string           `json:"adapter"`
	Interface  string           `json:"interface"`
	EgressGUID guidValue        `json:"egress_guid"`
	Families   []familySnapshot `json:"families"`
}

type defaultRouteCandidate struct {
	Family        uint16
	Interface     uint32
	Metric        uint64
	KnownPhysical bool
	Forwarding    bool
}

// selectEgress accepts only unambiguous default routes over known physical
// media. Any active tunnel/unknown adapter or forwarding configuration fails
// closed rather than silently selecting a route that can bypass the TUN.
func selectEgress(routes []defaultRouteCandidate) (uint32, error) {
	type choice struct {
		index  uint32
		metric uint64
		tied   bool
	}
	choices := make(map[uint16]choice, 2)
	for _, route := range routes {
		if route.Family != ipv4Family && route.Family != ipv6Family || route.Interface == 0 || !route.KnownPhysical || route.Forwarding {
			return 0, errUnsafeEgress
		}
		selected, exists := choices[route.Family]
		if !exists || route.Metric < selected.metric {
			choices[route.Family] = choice{index: route.Interface, metric: route.Metric}
			continue
		}
		if route.Metric == selected.metric && route.Interface != selected.index {
			selected.tied = true
			choices[route.Family] = selected
		}
	}
	var selected uint32
	for _, route := range choices {
		if route.tied || selected != 0 && selected != route.index {
			return 0, errUnsafeEgress
		}
		selected = route.index
	}
	if selected == 0 {
		return 0, errUnsafeEgress
	}
	return selected, nil
}

// planWeakHostRestore restores only a true value that Xray may have changed
// to false. A false snapshot was never changed by Xray's outbound guard, and a
// current true value is already restored or was changed by another program.
func planWeakHostRestore(before, current bool) bool {
	return before && !current
}

func validJournal(j journal) error {
	if j.Version != journalVersion || !validRunLeaf(j.RunDir, "run-") || !validRunLeaf(j.Adapter, "ZXray-") ||
		j.Interface == "" || len(j.Interface) > 1024 || !utf8.ValidString(j.Interface) || strings.IndexByte(j.Interface, 0) >= 0 ||
		!validGUID(j.EgressGUID) || len(j.Families) > 2 {
		return errors.New("TUN recovery journal is unsupported or invalid")
	}
	seen := uint16(0)
	for _, family := range j.Families {
		bit := uint16(0)
		switch family.Family {
		case ipv4Family:
			bit = 1
		case ipv6Family:
			bit = 2
		default:
			return errors.New("TUN recovery journal contains an unsupported address family")
		}
		if seen&bit != 0 {
			return errors.New("TUN recovery journal repeats an address family")
		}
		seen |= bit
	}
	return nil
}

func validRunLeaf(name, prefix string) bool {
	if len(name) != len(prefix)+32 || !strings.HasPrefix(name, prefix) {
		return false
	}
	suffix := name[len(prefix):]
	_, err := hex.DecodeString(suffix)
	return err == nil && strings.ToLower(suffix) == suffix
}

func validGUID(guid guidValue) bool {
	if guid.Data1|uint32(guid.Data2)|uint32(guid.Data3) != 0 {
		return true
	}
	for _, b := range guid.Data4 {
		if b != 0 {
			return true
		}
	}
	return false
}

func (j journal) run(root string) Run {
	return Run{
		Dir:       filepath.Join(root, j.RunDir),
		Adapter:   j.Adapter,
		Interface: j.Interface,
	}
}
