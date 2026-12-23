package repository

import (
	"fmt"
	"strings"
	"testing"
)

// A window holds a bounded number of an agent's strings, each cut and storable.
func TestWindowAccumulatorsAreBounded(t *testing.T) {
	sec := newSecWindowAcc()
	long := "\x00" + strings.Repeat("c", 4096)
	for i := range 1000 {
		sec.addEvent(fmt.Sprint("severity", i), fmt.Sprint(i, long))
	}
	sec.addEvent("high", "")
	if n := len(sec.sevCounts); n != 1 || sec.totalEvents != 1001 {
		t.Errorf("%d severities of %d events, want 1 of 1001", n, sec.totalEvents)
	}
	if n := len(sec.catCounts); n != accCategories+1 || sec.catCounts["other"] != 1000-accCategories {
		t.Errorf("%d categories, %d others", n, sec.catCounts["other"])
	}
	for category := range sec.catCounts {
		if len(category) > accKeyBytes+len(liveTruncMarker) || strings.IndexByte(category, 0) >= 0 {
			t.Fatalf("category of %d bytes: %q", len(category), category[:20])
		}
	}
	fw := newFWWindowAcc()
	for i := range accSources + 10 {
		fw.addEvent(&fwEventInMem{Action: "drop", SrcIP: fmt.Sprint(i)})
	}
	if n := len(fw.srcIPs); n != accSources || fw.more.other != 10 || fw.dropCount != accSources+10 {
		t.Errorf("%d sources, %d past the bound, %d drops", n, fw.more.other, fw.dropCount)
	}
}
