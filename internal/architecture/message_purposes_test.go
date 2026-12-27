package architecture_test

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"testing"

	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
)

// The purposes of the messages IAMKit sends are Go constants; the tables that
// store a purpose list them again in CHECK constraints. A purpose missing
// there fails at run time only, so the latest definition of each constraint
// must list exactly the Go purposes.
func purposeConstraints() map[string][]string {
	emails := slices.Clone(authentication.PreviewPurposes)
	sent := append(slices.Clone(emails), authentication.SMSPurposePhone)
	return map[string][]string{
		"email_templates_purpose_check":           emails,
		"delivery_activity_purpose_check":         sent,
		"delivery_activity_failure_purpose_check": sent,
	}
}

func purposeViolations(migrations map[string]string, constraints map[string][]string) []string {
	var out []string
	for _, constraint := range slices.Sorted(maps.Keys(constraints)) {
		definition := regexp.MustCompile(`(?i)CONSTRAINT\s+` + constraint + `\s+CHECK\s*\(\([a-z_]+ = ANY \(ARRAY\[([^\]]*)\]`)
		var list, from string
		for _, name := range slices.Sorted(maps.Keys(migrations)) {
			for _, m := range definition.FindAllStringSubmatch(migrations[name], -1) {
				list, from = m[1], name
			}
		}
		if from == "" {
			out = append(out, "no migration defines the constraint "+constraint)
			continue
		}
		if got, want := quotedList(list), slices.Sorted(slices.Values(constraints[constraint])); !slices.Equal(got, want) {
			out = append(out, fmt.Sprintf("%s: %s %v differs from the Go purposes %v", from, constraint, got, want))
		}
	}
	return out
}

func TestMessagePurposesMatchConstraints(t *testing.T) {
	report(t, purposeViolations(readMigrations(t), purposeConstraints()))
}

func TestMessagePurposeLintCatchesDrift(t *testing.T) {
	want := map[string][]string{"a_check": {"login", "test"}}
	first := "CONSTRAINT a_check CHECK ((purpose = ANY (ARRAY['login'::text])))"
	latest := "ADD CONSTRAINT a_check CHECK ((purpose = ANY (ARRAY['test'::text, 'login'::text])))"
	expectViolations(t, purposeViolations(map[string]string{"001.up.sql": first, "002.up.sql": latest}, want))
	expectViolations(t, purposeViolations(map[string]string{"001.up.sql": first}, want), "differs from the Go purposes")
	expectViolations(t, purposeViolations(map[string]string{"001.up.sql": "SELECT 1"}, want), "no migration defines")
}
