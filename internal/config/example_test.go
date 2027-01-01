package config

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// configKeys lists the keys a configuration type reads, as section.key.
func configKeys(t reflect.Type, prefix string, into map[string]bool) {
	for i := range t.NumField() {
		f := t.Field(i)
		name := f.Tag.Get("mapstructure")
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		if f.Type.Kind() == reflect.Struct {
			configKeys(f.Type, prefix+name+".", into)
			continue
		}
		into[prefix+name] = true
	}
}

// The example documents every key the control plane reads, and names no key it does not read.
func TestExampleHoldsExactlyTheKeysThatAreRead(t *testing.T) {
	raw, err := os.ReadFile("../../config/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	configKeys(reflect.TypeOf(Config{}), "", read)
	named := map[string]bool{}
	for section, keys := range doc {
		for key := range keys {
			named[section+"."+key] = true
			if !read[section+"."+key] {
				t.Errorf("config.example.yaml names %s.%s, which nothing reads", section, key)
			}
		}
	}
	for key := range read {
		if !named[key] {
			t.Errorf("config.example.yaml does not name %s", key)
		}
	}
}
