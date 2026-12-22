package policy

import (
	"strings"
	"testing"
)

// "Local" is a time zone to Go, and a different one on every host.
func TestAWindowNeedsANamedTimeZone(t *testing.T) {
	const head = "apiVersion: stit/v1\nkind: AccessPolicy\nmetadata: {tenant: t, environment: production, name: w}\nspec:\n  window: {days: [mon], from: \"08:00\", to: \"16:00\", timezone: "
	for zone, known := range map[string]bool{"Europe/Belgrade": true, "UTC": true, "Local": false, `""`: false, "Mars/Base": false} {
		draft, issues := Parse([]byte(head + zone + "}\n"))
		if HasErrors(issues) {
			t.Fatal(issues)
		}
		_, issues = Compile("t", "production", draft)
		said := false
		for _, i := range issues {
			said = said || strings.Contains(i.Message, "window.timezone")
		}
		if said == known {
			t.Errorf("%s: known %v, issues %v", zone, known, issues)
		}
	}
}
