package domain

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// proxy-absent-keys.json says what a key means when the stored proxy settings of an application lack it. The dashboard
// and the WAF agent test their own reading against copies of it.
func TestFrontendProxyAbsentKeysFixture(t *testing.T) {
	raw, err := os.ReadFile("../../test/frontend-fixtures/proxy-absent-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		AbsentMeans map[string]any    `json:"absent_means"`
		NoDefault   map[string]string `json:"no_default"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	read := func(doc string) ProxyConfig {
		pc, err := ParseProxyConfig([]byte(doc))
		if err != nil {
			t.Fatalf("%s: %v", doc, err)
		}
		// One spelling for each value that has two.
		for flag, absent := range map[**bool]bool{&pc.BodySpool: true, &pc.FingerprintHeadersAnyPeer: true, &pc.VerifyCrawlerAddresses: false, &pc.BlockDetails: true} {
			if *flag == nil {
				*flag = &absent
			}
		}
		for _, list := range []*[]string{&pc.TrustedProxies, &pc.ReqHeaders.Remove, &pc.RespHeaders.Remove} {
			if len(*list) == 0 {
				*list = nil
			}
		}
		if len(pc.PathUpstreams) == 0 {
			pc.PathUpstreams = nil
		}
		if len(pc.BotExempt) == 0 {
			pc.BotExempt = nil
		}
		pc.trusted = nil
		return pc
	}
	absent := read("{}")
	for key, value := range table.AbsentMeans {
		one, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		doc := string(one)
		parts := strings.Split(key, ".")
		for i := len(parts) - 1; i >= 0; i-- {
			doc = `{"` + parts[i] + `":` + doc + `}`
		}
		if got := read(doc); !reflect.DeepEqual(got, absent) {
			t.Errorf("%s: absent is not %s\n got %+v\nwant %+v", key, one, got, absent)
		}
	}
	var walk func(prefix string, typ reflect.Type)
	walk = func(prefix string, typ reflect.Type) {
		for i := range typ.NumField() {
			name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			if name == "" {
				continue
			}
			key := strings.TrimPrefix(prefix+"."+name, ".")
			_, known := table.AbsentMeans[key]
			_, none := table.NoDefault[key]
			switch {
			case known, none:
			case typ.Field(i).Type.Kind() == reflect.Struct:
				walk(key, typ.Field(i).Type)
			default:
				t.Errorf("%s is not in the table", key)
			}
		}
	}
	walk("", reflect.TypeFor[ProxyConfig]())
}
