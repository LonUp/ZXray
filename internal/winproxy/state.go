package winproxy

// optionString preserves the distinction between an unset WinINet string
// option and an explicitly empty one.
type optionString struct {
	Set   bool   `json:"set"`
	Value string `json:"value,omitempty"`
}

type proxyOptions struct {
	Flags         uint32       `json:"flags"`
	Server        optionString `json:"server"`
	Bypass        optionString `json:"bypass"`
	AutoConfigURL optionString `json:"auto_config_url"`
}

type proxyLease struct {
	Version       uint32       `json:"version"`
	Before        proxyOptions `json:"before"`
	Applied       proxyOptions `json:"applied"`
	NotifyPending bool         `json:"notify_pending,omitempty"`
}

type restorePlan struct {
	flags  bool
	server bool
}

// planRestore only claims fields that still equal the values installed by us.
// Flags are restored only while the installed server string is also intact:
// otherwise an external proxy server could be disabled by restoring old flags.
// WinINet offers no compare-and-swap, so a change between query and set remains
// an unavoidable race.
func planRestore(current proxyOptions, lease proxyLease) restorePlan {
	serverOurs := current.Server == lease.Applied.Server
	return restorePlan{
		flags:  serverOurs && current.Flags == lease.Applied.Flags,
		server: serverOurs,
	}
}
