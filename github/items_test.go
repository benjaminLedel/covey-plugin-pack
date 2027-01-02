package github

import (
	"testing"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

// The signature reads back item by item, as SignsWorkItems promises.
func TestWorkSignatureReadsBackAsItems(t *testing.T) {
	check := workCheck{}
	waiting := check.addThread(nil, "pull:acme/app#3", []Comment{{ID: 77}}, "0123456789abcdef", "bot", false)
	sig := workSig(check.addThread(waiting, "issue:acme/app#9", nil, "", "bot", false))
	items, ok := target.WorkEntries(sig)
	if !target.SignsItems(System{}) || !ok || len(items) != 2 || items[1].Key != "pull:acme/app#3" || items[1].Version != "77+0123456789ab" {
		t.Fatalf("%q read as %v, %v", sig, items, ok)
	}
}
