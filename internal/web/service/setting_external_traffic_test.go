package service

import (
	"testing"
)

// A save with the inform switch on and no destination would POST the full
// payload nowhere every traffic tick (#7263): it is refused at save time.
func TestSaveExternalTrafficInformRequiresURIWhenEnabled(t *testing.T) {
	initTrafficTestDB(t)
	s := new(SettingService)
	const endpoint = "https://example.test/traffic"
	for _, tc := range []struct {
		name, uri, wantURI, wantError string
		enabled                       bool
	}{
		{name: "disabled with no URI"},
		{name: "enabled with a valid URI", enabled: true, uri: " " + endpoint + " ", wantURI: endpoint},
		{name: "enabled with an empty URI", enabled: true, wantURI: endpoint, wantError: "external traffic inform URI is required when enabled"},
		{name: "enabled with a whitespace URI", enabled: true, uri: " \t ", wantURI: endpoint, wantError: "external traffic inform URI is required when enabled"},
		{name: "disable and clear"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings, err := s.GetAllSetting()
			if err != nil {
				t.Fatal(err)
			}
			settings.ExternalTrafficInformEnable, settings.ExternalTrafficInformURI = tc.enabled, tc.uri
			err = s.UpdateAllSetting(settings, SecretClears{})
			if tc.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || err.Error() != tc.wantError {
				t.Errorf("save error = %v, want %q", err, tc.wantError)
			}
			stored, err := s.GetAllSetting()
			if err != nil {
				t.Fatal(err)
			}
			if stored.ExternalTrafficInformEnable != tc.enabled || stored.ExternalTrafficInformURI != tc.wantURI {
				t.Errorf("stored settings = (%t, %q), want (%t, %q)", stored.ExternalTrafficInformEnable, stored.ExternalTrafficInformURI, tc.enabled, tc.wantURI)
			}
		})
	}
}

// The cadence is bounded to 5-3600s; a client that omits the field keeps the
// stored interval instead of resetting it to the default (#7266).
func TestUpdateAllSettingValidatesAndPreservesTrafficInformInterval(t *testing.T) {
	initTrafficTestDB(t)
	s := new(SettingService)

	settings, err := s.GetAllSetting()
	if err != nil {
		t.Fatal(err)
	}
	settings.TrafficInformInterval = 120
	if err := s.UpdateAllSetting(settings, SecretClears{}); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.GetExternalTrafficInformConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Enabled || cfg.Interval != 0 {
		t.Fatalf("config while disabled = %+v, want zero", cfg)
	}

	for _, seconds := range []int{1, 4, 3601, -5} {
		bad, err := s.GetAllSetting()
		if err != nil {
			t.Fatal(err)
		}
		bad.TrafficInformInterval = seconds
		if err := s.UpdateAllSetting(bad, SecretClears{}); err == nil {
			t.Errorf("UpdateAllSetting accepted an interval of %d", seconds)
		}
	}
	if got, _ := s.getString("externalTrafficInformInterval"); got != "120" {
		t.Fatalf("a rejected save must not touch the stored interval: %q, want 120", got)
	}

	// A client that omits the interval (0) keeps the stored value.
	omit, err := s.GetAllSetting()
	if err != nil {
		t.Fatal(err)
	}
	omit.TrafficInformInterval = 0
	if err := s.UpdateAllSetting(omit, SecretClears{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.getString("externalTrafficInformInterval"); got != "120" {
		t.Fatalf("omitting the interval reset the stored value to %q, want 120", got)
	}
}

// A malformed or missing stored interval falls back to the 5s default at read
// time, so a corrupted row can never stop deliveries.
func TestGetExternalTrafficInformConfigFallsBackToDefaultInterval(t *testing.T) {
	initTrafficTestDB(t)
	s := new(SettingService)
	if err := s.SetExternalTrafficInformEnable(true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetExternalTrafficInformURI("https://example.test/traffic"); err != nil {
		t.Fatal(err)
	}
	for _, broken := range []string{"0", "-1", "99999999", "soon"} {
		if err := s.saveSetting(externalTrafficInformIntervalKey, broken); err != nil {
			t.Fatal(err)
		}
		cfg, err := s.GetExternalTrafficInformConfig()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Interval != 5*1e9 {
			t.Errorf("stored interval %q read back as %v, want the 5s default", broken, cfg.Interval)
		}
		if cfg.URI != "https://example.test/traffic" {
			t.Errorf("URI = %q, want the stored destination", cfg.URI)
		}
	}

	// An empty URI on an enabled inform reports why it is skipped (#7263).
	if err := s.saveSetting("externalTrafficInformURI", ""); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.GetExternalTrafficInformConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Enabled || cfg.SkipReason != "ExternalTrafficInformURI is empty" {
		t.Fatalf("enabled with an empty URI = %+v, want SkipReason %q", cfg, "ExternalTrafficInformURI is empty")
	}
}
