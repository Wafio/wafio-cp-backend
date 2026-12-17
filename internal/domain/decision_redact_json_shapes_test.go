package domain

import "testing"

type jsonShape struct {
	name, body string
	m          MatchEvidence
}

func jsonShapes() []jsonShape {
	flaggedValue := "<img src=x onerror=alert(1)>"
	known := MatchEvidence{Source: "body.json:token", Exact: true, Flagged: &flaggedValue}
	multi := MatchEvidence{Source: "body:hpp:token", Exact: true}
	named := MatchEvidence{Source: "body.json:token", Exact: true}
	cred := MatchEvidence{Source: "body.json:token", Exact: true, Credential: true}
	return []jsonShape{
		{"bare literals under a secret name", `{"password":12.5,"token":true,"secret":null,"note":7}`, MatchEvidence{}},
		{"bare literal in a secret array", `{"tokens":[1,false,"a",null,{"x":2}]}`, MatchEvidence{}},
		{"unquoted key is copied through", `{password:"x",pin:5,"pin":6}`, MatchEvidence{}},
		{"garbage between values", `{"password":"a" junk,"x":"b"}`, MatchEvidence{}},
		{"value after a closed container", `{"a":{"b":1},"password":"p","c":[1,2],"token":"t"}`, MatchEvidence{}},
		{"top level array of objects", `[{"password":"a"},{"user":"b","pin":3}]`, MatchEvidence{}},
		{"top level scalar", `"password"`, MatchEvidence{}},
		{"already redacted", `{"password":"[redacted]","token":"[redacted]"}`, MatchEvidence{}},
		{"named key, scalar", `{"token":"abc","other":"def"}`, named},
		{"named key, container is kept", `{"token":{"a":"x","password":"y"},"z":1}`, named},
		{"named key, container under a credential check", `{"token":{"a":"x"},"z":1}`, cred},
		{"named key, container when the value is known", `{"token":["a",{"b":"c"}],"z":1}`, known},
		{"known value is kept, other redacted", `{"token":"` + flaggedValue + `","d":{"token":"victim"}}`, known},
		{"credential check reduces the value", `{"token":"Zq8!v2Rt","t":1}`, cred},
		{"several target keys keep payloads only", `{"token":"plain","a":{"token":"<script>"},"token ":"x"}`, multi},
		{"several target keys in an array", `{"token":["plain","<script>alert(1)</script>",7]}`, multi},
		{"cut after the key", `{"token":`, named},
		{"cut inside a nested string", `{"a":{"token":"<scr`, multi},
		{"escaped and encoded key names", `{"pass\u0077ord":"x","%70assword":"y","to%6Ben":"z"}`, MatchEvidence{}},
		{"keys differ in case", `{"PASSWORD":"x","Token":"y"}`, named},
		{"closers without openers", `}]"password":"x"}]`, MatchEvidence{}},
		{"comma and colon runs", `{,,"password"::"x",,}`, MatchEvidence{}},
		{"wide secret array", `{"tokens":["a","b","c","d"],"ok":"fine"}`, MatchEvidence{}},
	}
}

// Odd JSON shapes go through the redaction walk the same way each time: what parses is
// redacted, what does not is copied through.
func TestRedactJSONShapes(t *testing.T) {
	want := map[string]string{
		"bare literals under a secret name":             "{\"password\":\"[redacted]\",\"token\":true,\"secret\":null,\"note\":7}",
		"bare literal in a secret array":                "{\"tokens\":[\"[redacted]\",false,\"[redacted]\",null,{\"x\":\"[redacted]\"}]}",
		"unquoted key is copied through":                "{password:\"x\",pin:5,\"pin\":\"[redacted]\"}",
		"garbage between values":                        "{\"password\":\"[redacted]\" \"[redacted]\",\"x\":\"b\"}",
		"value after a closed container":                "{\"a\":{\"b\":1},\"password\":\"[redacted]\",\"c\":[1,2],\"token\":\"[redacted]\"}",
		"top level array of objects":                    "[{\"password\":\"[redacted]\"},{\"user\":\"b\",\"pin\":\"[redacted]\"}]",
		"top level scalar":                              "\"password\"",
		"already redacted":                              "{\"password\":\"[redacted]\",\"token\":\"[redacted]\"}",
		"named key, scalar":                             "{\"token\":\"abc\",\"other\":\"def\"}",
		"named key, container is kept":                  "{\"token\":{\"a\":\"x\",\"password\":\"[redacted]\"},\"z\":1}",
		"named key, container under a credential check": "{\"token\":{\"a\":\"[redacted]\"},\"z\":1}",
		"named key, container when the value is known":  "{\"token\":[\"[redacted]\",{\"b\":\"[redacted]\"}],\"z\":1}",
		"known value is kept, other redacted":           "{\"token\":\"<img src=x onerror=alert(1)>\",\"d\":{\"token\":\"[redacted]\"}}",
		"credential check reduces the value":            "{\"token\":\"[redacted:len=8]\",\"t\":1}",
		"several target keys keep payloads only":        "{\"token\":\"[redacted]\",\"a\":{\"token\":\"<script>\"},\"token \":\"[redacted]\"}",
		"several target keys in an array":               "{\"token\":[\"[redacted]\",\"<script>alert(1)</script>\",\"[redacted]\"]}",
		"cut after the key":                             "{\"token\":",
		"cut inside a nested string":                    "{\"a\":{\"token\":\"<scr",
		"escaped and encoded key names":                 "{\"pass\\u0077ord\":\"[redacted]\",\"%70assword\":\"[redacted]\",\"to%6Ben\":\"[redacted]\"}",
		"keys differ in case":                           "{\"PASSWORD\":\"[redacted]\",\"Token\":\"y\"}",
		"closers without openers":                       "}]\"password\":\"x\"}]",
		"comma and colon runs":                          "{,,\"password\"::\"[redacted]\",,}",
		"wide secret array":                             "{\"tokens\":[\"[redacted]\",\"[redacted]\",\"[redacted]\",\"[redacted]\"],\"ok\":\"fine\"}",
	}
	for _, s := range jsonShapes() {
		w, ok := want[s.name]
		if !ok {
			t.Errorf("%s: no expected output", s.name)
			continue
		}
		if got := RedactDecisionBody(s.body, "json", s.m); got != w {
			t.Errorf("%s:\n got  %s\n want %s", s.name, got, w)
		}
	}
}
