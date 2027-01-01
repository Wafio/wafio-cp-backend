package engine

import (
	"strconv"
	"strings"
)

// Four transforms decode more than they did in v2.3.0. A rule condition reads a value both ways where
// the two differ, as an agent does: a rule that restricts holds when either text does, and an exemption
// needs both. So what matched a rule still matches it, and no exemption takes a request it did not.

var earlierTransforms = map[string]Transform{
	"base64_decode":      base64Strict,
	"html_entity_decode": htmlEntityDecodeEarlier,
	"js_decode":          func(s string) string { return decodeJS(s, false) },
	"url_decode_uni":     func(s string) string { return decodeUni(s, false) },
}

// transformReadings applies the transforms of names in order, skipping unknown ones (a saved rule must
// never fail closed because of a typo): as they decode now, and as earlier releases did. The second
// text is followed by itself only from the first step on that gives another result.
func transformReadings(input string, names []string) (now, before string) {
	now, before = input, input
	for _, name := range names {
		t, ok := ValidTransforms[name]
		if !ok {
			continue
		}
		next := t(now)
		switch old, decodesMore := earlierTransforms[name]; {
		case decodesMore:
			before = old(before)
		case before == now:
			before = next
		default:
			before = t(before)
		}
		now = next
	}
	return now, before
}

var htmlNamedEntities = map[string]rune{
	"amp": '&', "lt": '<', "gt": '>', "quot": '"', "apos": '\'',
	"nbsp": 0x00A0, "copy": 0x00A9, "reg": 0x00AE, "trade": 0x2122,
	"hellip": 0x2026, "mdash": 0x2014, "ndash": 0x2013,
	"laquo": 0x00AB, "raquo": 0x00BB, "euro": 0x20AC,
	"pound": 0x00A3, "yen": 0x00A5, "cent": 0x00A2,
	"sect": 0x00A7, "para": 0x00B6, "middot": 0x00B7,
	"bull": 0x2022, "dagger": 0x2020, "deg": 0x00B0,
	"plusmn": 0x00B1, "frac12": 0x00BD, "times": 0x00D7, "divide": 0x00F7,
}

// htmlEntityDecodeEarlier knows a few names, and a reference only with its ';'.
func htmlEntityDecodeEarlier(s string) string {
	if !strings.ContainsRune(s, '&') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '&' {
			b.WriteByte(s[i])
			i++
			continue
		}
		end := -1
		for j := i + 1; j < len(s) && j <= i+10; j++ {
			if s[j] == ';' {
				end = j
				break
			}
			if s[j] == '&' {
				break
			}
		}
		if end == -1 {
			b.WriteByte('&')
			i++
			continue
		}
		name := s[i+1 : end]
		if r, ok := htmlNamedEntities[name]; ok {
			b.WriteRune(r)
			i = end + 1
			continue
		}
		if len(name) > 1 && name[0] == '#' {
			var v int64
			var ok bool
			if name[1] == 'x' || name[1] == 'X' {
				v, ok = decodeHexRun(name[2:], len(name)-2)
			} else {
				var err error
				v, err = strconv.ParseInt(name[1:], 10, 32)
				ok = err == nil && v >= 0
			}
			if ok && isValidRuneValue(v) {
				b.WriteRune(rune(v))
				i = end + 1
				continue
			}
		}
		b.WriteByte('&')
		i++
	}
	return b.String()
}
