package engine

import "encoding/json"

// keptSetting is a key of rules_json that a save keeps when the document does not name it.
type keptSetting struct {
	section, key string
	newSection   bool            // the section is added when the document has none
	ifNoneStored json.RawMessage // the value where no document is stored; nil leaves the key out
}

var keptSettings = []keptSetting{
	{section: "geo", key: "block_unknown_country", newSection: true, ifNoneStored: json.RawMessage("true")},
	// A section that holds only the list leaves bot protection off, as no section does.
	{section: "bot_protection", key: "good_bots", newSection: true},
	// No challenge section is added: an application without one takes the project's.
	{section: "challenge", key: "page_status"},
	{section: "l7_flood", key: "max_requests_per_address"},
}

// KeepCountryChoice completes a saved rules_json with the keptSettings it does not name, from the stored
// document: absent stays absent, and [] and 0 are values. With nothing stored geo.block_unknown_country is true,
// as a new project has it. stored runs only when a setting is missing.
func KeepCountryChoice(doc []byte, stored func() ([]byte, error)) ([]byte, error) {
	var top map[string]json.RawMessage
	if json.Unmarshal(doc, &top) != nil || top == nil {
		return doc, nil
	}
	var missing []keptSetting
	for _, s := range keptSettings {
		if section, value, ok := settingAt(top, s.section, s.key); ok && value == nil && (section != nil || s.newSection) {
			missing = append(missing, s)
		}
	}
	if len(missing) == 0 {
		return doc, nil
	}
	old, err := stored()
	if err != nil {
		return nil, err
	}
	var oldTop map[string]json.RawMessage
	if old != nil && json.Unmarshal(old, &oldTop) != nil {
		return doc, nil
	}
	changed := false
	for _, s := range missing {
		value := s.ifNoneStored
		if old != nil {
			_, value, _ = settingAt(oldTop, s.section, s.key)
		}
		if value == nil {
			continue
		}
		if err := putSetting(top, s.section, s.key, value); err != nil {
			return nil, err
		}
		changed = true
	}
	if !changed {
		return doc, nil
	}
	return json.Marshal(top)
}

// putSetting writes section.key of a rules_json whose section is an object or absent.
func putSetting(top map[string]json.RawMessage, section, key string, value json.RawMessage) error {
	obj, _, _ := settingAt(top, section, key)
	if obj == nil {
		obj = map[string]json.RawMessage{}
	}
	for _, k := range foldKeys(obj, key) {
		delete(obj, k)
	}
	obj[key] = value
	name := section
	for _, k := range foldKeys(top, section) {
		name = k
	}
	out, err := json.Marshal(obj)
	top[name] = out
	return err
}

// settingAt reads section.key of a rules_json. value is nil where it is absent or null, and ok is false where
// the section is not an object.
func settingAt(top map[string]json.RawMessage, section, key string) (obj map[string]json.RawMessage, value json.RawMessage, ok bool) {
	for _, k := range foldKeys(top, section) {
		if json.Unmarshal(top[k], &obj) != nil {
			return nil, nil, false
		}
	}
	for _, k := range foldKeys(obj, key) {
		if string(obj[k]) != "null" {
			value = obj[k]
		}
	}
	return obj, value, true
}
