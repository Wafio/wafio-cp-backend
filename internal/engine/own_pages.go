// The response templates of the challenge block: which of the stored texts are the customer's own. A read
// fills an empty template with the built-in text and a save stores it, so a stored text alone does not say.

package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
)

// shippedPages are the SHA-256 of every built-in text shipped for each template, whitespace at the ends
// left out. Stored documents hold copies of older texts, so a change to a built-in one adds its line here
// and removes none.
var shippedPages = map[string][]string{
	"custom_js_challenge_html": {
		"8e2c7fb87abe2c100dac7bbcaf4e048ea21e6a263a5c99e78613d968ad187dbc",
		"f34ff04def9d2f13b10721cf1b632209f7d8494f735e5e570505c017eb2e3a5f",
	},
	"custom_click_puzzle_html": {
		"803e4bcc9a24d68b32db132912481f061c326ba547e4d599383e65cda91ecd40",
	},
	"custom_ip_rep_block_html": {
		"accb39b06eebf39e84bf919cf50cc4fac98f48b355f1db521458ddada4421fb1",
		"0501d5b71fefd5f4224f2598378963b567e98084f7ac030520698b9e04580824",
	},
	"custom_block_html": {
		"2454727e56b63ee43ddd4bf6b572c444ca7ba652a87d9cbaccfc91cb9a7217d1",
		"0acaa7a1cc95111e151ac69e4ee07bcf6ec4e7df98b5a8f39536b061d9dd8111",
	},
	"custom_policy_block_html": {
		"71ea3ff3473501ffbce0805adb9abc9c0ccb80bb2c1b3c5763f8e362ac3a6131",
		"c8b8c03863fd38b63e9dd481fbbf3e5f116922a8a0e35627d53151bc74833803",
	},
	"custom_geo_block_html": {
		"31909bd19a6583baed4b64ce50f05da5f794909a480b2a4a6cb404a76cd56123",
		"43d4a41977f9759307f575612e7f9eb2627e885307376c08e03cf3094865b95d",
	},
	"custom_waf_block_json": {
		"7b66b6b78389a11fcbb2ebc3cdd8d8e3e3b44099bc7df19642ffddbd64e4fa40",
	},
	"custom_policy_block_json": {
		"8ea0622daa86dcc60815eb006f8ded847cfaf0f62d1ef72eae3979ec338283db",
	},
	"custom_geo_block_json": {
		"8ea0622daa86dcc60815eb006f8ded847cfaf0f62d1ef72eae3979ec338283db",
	},
	"custom_ip_rep_block_json": {
		"9a60a0216c2c7693828172bebd380ea8b77ca02177b5c70f871a60a85c35e12d",
	},
	"custom_waf_block_xml": {
		"4428f498d4a9ba9553f26f8ba286ed93c373cd712b5a9c8bbced383b2a5eb4e5",
	},
	"custom_policy_block_xml": {
		"339af487beaaefa73bbf62dc774a5c579eafe01dc345cd9a9dba39b8c51be762",
	},
	"custom_geo_block_xml": {
		"339af487beaaefa73bbf62dc774a5c579eafe01dc345cd9a9dba39b8c51be762",
	},
	"custom_ip_rep_block_xml": {
		"5757df3d61d21e2672c11416a4c8273ddb363887aef7d1a967ebc8f1ebdee29c",
	},
}

// OwnPages names, sorted, the templates of the challenge block of rules that hold a text of the customer's
// own: one that is not empty and is none of the built-in texts. It never returns nil.
func OwnPages(rules []byte) []string {
	var doc struct {
		Challenge map[string]any `json:"challenge"`
	}
	_ = json.Unmarshal(rules, &doc) // a value of the wrong type leaves the rest decoded
	own := []string{}
	for key, shipped := range shippedPages {
		text, _ := doc.Challenge[key].(string)
		text = strings.TrimSpace(text)
		sum := sha256.Sum256([]byte(text))
		if text != "" && !slices.Contains(shipped, hex.EncodeToString(sum[:])) {
			own = append(own, key)
		}
	}
	slices.Sort(own)
	return own
}
