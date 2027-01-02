package config

import "testing"

// A scan has no profile, so a profile that cannot be read changes nothing.
func TestScanBaseURL(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/dev/null")
	for _, tc := range []struct{ flag, env, want string }{
		{"", "", "https://api.kaizenaisystems.com"},
		{"", "https://a.example/", "https://a.example"},
		{"https://b.example//", "https://a.example", "https://b.example"},
		{"http://localhost:8080", "http://a.example", "http://localhost:8080"},
		{"", "http://a.example", ""}, {"", " ", ""}, {"https://u:p@a.example", "", ""}, {"https://a.example?x=1", "", ""},
	} {
		t.Setenv("KAIZEN_API_BASE_URL", tc.env)
		if got, err := ScanBaseURL(tc.flag); got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%+v: %q, %v", tc, got, err)
		}
	}
}
