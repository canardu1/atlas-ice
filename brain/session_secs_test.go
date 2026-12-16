package main

import (
	"strings"
	"testing"
)

// Short bot sessions read in seconds: "median 0 min" said nothing.
func TestReportSessionLengthsInSeconds(t *testing.T) {
	b := testBrain(t)
	secs := []float64{0.4, 1.2, 2.6, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 95.4, 3720}
	for i, s := range secs {
		b.wk.session(i%5, s, "uname -a")
		b.wk.Sessions++
	}
	sec := section(renderReport(b.wk, nil, Seen{}, nil, testMeta), "AI shell")
	for _, want := range []string{
		"26 sessions",
		"Session length: median 12 s · p95 95 s · max 3720 s (1.0 h)",
		"Commands per session: median 2 · p95 4 · max 4",
	} {
		if !strings.Contains(sec, want) {
			t.Fatalf("missing %q in:\n%s", want, sec)
		}
	}
}

func TestPercentileNearestRank(t *testing.T) {
	xs := []float64{5, 1, 4, 2, 3}
	if percentile(xs, 50) != 3 || percentile(xs, 95) != 5 || percentile(xs, 100) != 5 || percentile(nil, 95) != 0 {
		t.Fatalf("p50 %v p95 %v", percentile(xs, 50), percentile(xs, 95))
	}
	if xs[0] != 5 {
		t.Fatal("percentile must not sort its input")
	}
	if fmtSecs(0.42) != "0.4 s" || fmtSecs(14) != "14 s" || fmtSecs(3720) != "3720 s (1.0 h)" || fmtSecs(300) != "300 s (5 min)" {
		t.Fatalf("%q %q %q %q", fmtSecs(0.42), fmtSecs(14), fmtSecs(3720), fmtSecs(300))
	}
}
