package winproxy

import "testing"

func TestPlanRestoreOnlyOwnsUnchangedFields(t *testing.T) {
	lease := proxyLease{
		Applied: proxyOptions{
			Flags:  3,
			Server: optionString{Set: true, Value: "127.0.0.1:1080"},
		},
	}

	tests := []struct {
		name    string
		current proxyOptions
		want    restorePlan
	}{
		{
			name: "both still ours",
			current: proxyOptions{
				Flags:  3,
				Server: optionString{Set: true, Value: "127.0.0.1:1080"},
			},
			want: restorePlan{flags: true, server: true},
		},
		{
			name: "user changed proxy server while flags remained ours",
			current: proxyOptions{
				Flags:  3,
				Server: optionString{Set: true, Value: "user.example:3128"},
			},
			want: restorePlan{},
		},
		{
			name: "user changed flags",
			current: proxyOptions{
				Flags:  9,
				Server: optionString{Set: true, Value: "127.0.0.1:1080"},
			},
			want: restorePlan{server: true},
		},
		{
			name: "empty server is not our installed server",
			current: proxyOptions{
				Flags:  3,
				Server: optionString{Set: true},
			},
			want: restorePlan{},
		},
		{
			name: "both changed",
			current: proxyOptions{
				Flags:  9,
				Server: optionString{Set: true, Value: "user.example:3128"},
			},
			want: restorePlan{},
		},
		{
			name: "unmanaged bypass and PAC changes do not interfere",
			current: proxyOptions{
				Flags:         3,
				Server:        optionString{Set: true, Value: "127.0.0.1:1080"},
				Bypass:        optionString{Set: true, Value: "localhost"},
				AutoConfigURL: optionString{Set: true, Value: "https://user.example/proxy.pac"},
			},
			want: restorePlan{flags: true, server: true},
		},
		{
			name: "removed server is not our installed server",
			current: proxyOptions{
				Flags:  3,
				Server: optionString{},
			},
			want: restorePlan{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := planRestore(tc.current, lease); got != tc.want {
				t.Fatalf("planRestore() = %+v, want %+v", got, tc.want)
			}
		})
	}
}
