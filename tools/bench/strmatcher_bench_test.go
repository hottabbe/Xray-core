package bench

import (
	"fmt"
	"testing"

	"github.com/xtls/xray-core/common/geodata/strmatcher"
)

const (
	domainRuleCount = 1024 // 1 semantic root + 1023 generated suffix rules
	fullRuleCount   = 64
	substrRuleCount = 8
)

func buildBenchIndexMatcher(mph bool) strmatcher.IndexMatcher {
	var m strmatcher.IndexMatcher
	if mph {
		m = strmatcher.NewMphIndexMatcher()
	} else {
		m = strmatcher.NewLinearIndexMatcher()
	}
	m.Add(strmatcher.DomainMatcher("example.com"))
	for i := 0; i < domainRuleCount-1; i++ {
		m.Add(strmatcher.DomainMatcher(fmt.Sprintf("d%d.example.com", i)))
	}
	for i := 0; i < fullRuleCount; i++ {
		m.Add(strmatcher.FullMatcher(fmt.Sprintf("f%d.example.net", i)))
	}
	for i := 0; i < substrRuleCount; i++ {
		m.Add(strmatcher.SubstrMatcher(fmt.Sprintf("kw%d", i)))
	}
	if err := m.Build(); err != nil {
		panic(err)
	}
	return m
}

// BenchmarkStrMatcherMatch compares linear and MPH geodata-style domain
// matchers on hit and miss lookups. Rule set: 1024 domain, 64 full, 8 substr.
func BenchmarkStrMatcherMatch(b *testing.B) {
	cases := []struct {
		name  string
		input string
	}{
		{"DomainHit", "sub.d500.example.com"},
		{"FullHit", "f10.example.net"},
		{"SubstrHit", "cdn.kw3.test"},
		{"Miss", "nohit.invalid.test"},
	}
	for _, mph := range []bool{false, true} {
		impl := "Linear"
		if mph {
			impl = "MPH"
		}
		m := buildBenchIndexMatcher(mph)
		for _, tc := range cases {
			tc := tc
			b.Run(impl+"/Match/"+tc.name, func(b *testing.B) {
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					benchSink = len(m.Match(tc.input))
				}
			})
			b.Run(impl+"/MatchAny/"+tc.name, func(b *testing.B) {
				b.ReportAllocs()
				b.ResetTimer()
				var hit bool
				for i := 0; i < b.N; i++ {
					hit = m.MatchAny(tc.input)
				}
				if hit {
					benchSink = 1
				}
			})
		}
	}
}
