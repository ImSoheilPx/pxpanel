package service

import (
	"strconv"
	"time"

	"github.com/ImSoheilPx/pxpanel/internal/database"
	"github.com/ImSoheilPx/pxpanel/internal/database/model"
)

const (
	externalTrafficInformIntervalKey = "externalTrafficInformInterval"
	minExternalTrafficInformInterval = 5
	maxExternalTrafficInformInterval = 3600
)

// ExternalTrafficInformConfig is one committed snapshot of the webhook settings.
type ExternalTrafficInformConfig struct {
	Enabled  bool
	URI      string
	Interval time.Duration
	// SkipReason says why an enabled webhook cannot be sent; it never quotes the stored URI.
	SkipReason string
}

// GetExternalTrafficInformConfig reads the whole inform configuration in one
// query, so the traffic job can decide without touching the settings three
// times per tick (#7266). Disabled reports a zero config; enabled-with-bad-URI
// reports Enabled with SkipReason instead of an error, so accounting continues.
func (s *SettingService) GetExternalTrafficInformConfig() (ExternalTrafficInformConfig, error) {
	keys := []string{"externalTrafficInformEnable", "externalTrafficInformURI", externalTrafficInformIntervalKey}
	var rows []model.Setting
	if err := database.GetDB().Where("key IN ?", keys).Find(&rows).Error; err != nil {
		return ExternalTrafficInformConfig{}, err
	}
	stored := make(map[string]string, len(rows))
	for _, row := range rows {
		stored[row.Key] = row.Value
	}
	effective := func(key string) string { return effectiveSettingValue(key, stored[key]) }
	if effective("externalTrafficInformEnable") != "true" {
		return ExternalTrafficInformConfig{}, nil
	}
	seconds, err := strconv.Atoi(effective(externalTrafficInformIntervalKey))
	if err != nil || !validExternalTrafficInformInterval(seconds) {
		seconds = minExternalTrafficInformInterval
	}
	cfg := ExternalTrafficInformConfig{Enabled: true, Interval: time.Duration(seconds) * time.Second}
	// A url.Parse error quotes the URI, credentials included, so it is not passed on.
	switch uri, err := SanitizeHTTPURL(stored["externalTrafficInformURI"]); {
	case err != nil:
		cfg.SkipReason = "ExternalTrafficInformURI is not a valid http(s) URL"
	case uri == "":
		cfg.SkipReason = "ExternalTrafficInformURI is empty"
	default:
		cfg.URI = uri
	}
	return cfg, nil
}
