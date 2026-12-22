package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAListThatNamesNothingIsRefusedAtLoad: a blank entry is dropped, so a
// deny_tool or allow_domains holding only blanks loaded as no rule at all, in a
// file that reads as if it held one.
func TestAListThatNamesNothingIsRefusedAtLoad(t *testing.T) {
	load := func(file, doc string) error {
		path := filepath.Join(t.TempDir(), file)
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		return err
	}
	for _, field := range []string{"deny_tool", "allow_domains"} {
		for _, list := range []string{`[""]`, `["", ""]`, `[" "]`, `["\t"]`} {
			for file, doc := range map[string]string{
				"p.yaml": "- name: fine\n  target: \"*\"\n- name: shop\n  target: \"*\"\n  " + field + ": " + list + "\n",
				"p.json": `{"name":"shop","target":"*","` + field + `":` + list + `}`,
			} {
				if err := load(file, doc); err == nil || !strings.Contains(err.Error(), `policy "shop": `+field) {
					t.Errorf("%s %s in %s: got %v, want a refusal that names the policy and the field", field, list, file, err)
				}
			}
		}
		if err := load("p.json", `{"target":"agent://unnamed/*","`+field+`":[""]}`); err == nil || !strings.Contains(err.Error(), `policy "agent://unnamed/*": `+field) {
			t.Errorf("%s in a policy with no name: got %v, want a refusal that names its target", field, err)
		}
		// A blank beside a name is dropped as it always was, and an empty list,
		// like an absent one, is no restriction.
		for _, list := range []string{`["a", ""]`, `[]`} {
			if err := load("p.json", `{"name":"shop","target":"*","`+field+`":`+list+`}`); err != nil {
				t.Errorf("%s %s: %v, want it to load as before", field, list, err)
			}
		}
	}
}

// TestAStoredListThatNamesNothingStillCompiles: a row an earlier version stored
// is compiled at every start and with every policy write. Refusing it here would
// keep the service down and every other policy unremovable.
func TestAStoredListThatNamesNothingStillCompiles(t *testing.T) {
	set, err := Compile([]Policy{{Name: "old", Target: "*", DenyTool: []string{""}, AllowDomains: []string{""}}})
	if err != nil || set.Len() != 1 {
		t.Fatalf("a stored policy with a list of blanks does not compile: %v", err)
	}
}
