package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestACostLimitThatIsNotANumberIsRefusedAtLoad: YAML writes .nan and .inf, and
// no cost is above either, so such a limit could never fire. Until this test the
// load did not say so, it panicked while hashing the set.
func TestACostLimitThatIsNotANumberIsRefusedAtLoad(t *testing.T) {
	for _, field := range []string{"deny_above_usd", "require_human_above_usd"} {
		for _, value := range []string{".nan", ".inf", "-.inf"} {
			t.Run(field+" "+value, func(t *testing.T) {
				file := filepath.Join(t.TempDir(), "p.yaml")
				if err := os.WriteFile(file, []byte("name: limit\ntarget: \"*\"\n"+field+": "+value+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				err := func() (err error) {
					defer func() {
						if r := recover(); r != nil {
							err = fmt.Errorf("panicked: %v", r)
						}
					}()
					_, err = Load(file)
					return err
				}()
				if err == nil || strings.Contains(err.Error(), "panicked") || !strings.Contains(err.Error(), `policy "limit": `+field) {
					t.Fatalf("got %v, want a refusal that names the policy and %s", err, field)
				}
			})
		}
	}
}
