package agentserver

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// The bot fields are held to their bounds at ingest and reach the stored row. An old agent sends none.
func TestBotFieldsAtIngest(t *testing.T) {
	signs := strings.Repeat("id.attack_tool:100,", 60) // 1140 bytes
	dec := &agentv1.WAFDecisionEvent{BotScore: -1, BotSigns: signs, GoodBot: strings.Repeat("é", 101), RequestId: "not-an-id!"}
	redactDecisionAtIngest(dec)
	row := decisionRowFromEvent("p", "a", "", dec)
	want := strings.Repeat("id.attack_tool:100,", 52) + "id.attack_tool:100"
	if row.BotScore != 0 || row.BotSigns != want || row.GoodBot != strings.Repeat("é", 100) || row.RequestID != "" || row.SignedIn {
		t.Fatalf("row %d %d %q %q %v", row.BotScore, len(row.BotSigns), row.GoodBot, row.RequestID, row.SignedIn)
	}

	kept := &agentv1.WAFDecisionEvent{BotScore: 150, BotSigns: "logins:60", GoodBot: "Monitor", RequestId: "aB3dE6gH9j", SignedIn: true}
	redactDecisionAtIngest(kept)
	row = decisionRowFromEvent("p", "a", "", kept)
	if row.BotScore != 150 || row.BotSigns != "logins:60" || row.GoodBot != "Monitor" || row.RequestID != "aB3dE6gH9j" || !row.SignedIn {
		t.Fatalf("row %+v", row)
	}

	whole := strings.Repeat("a", maxBotSignsBytes)
	dec = &agentv1.WAFDecisionEvent{BotSigns: whole}
	capBotFields(dec)
	if dec.BotSigns != whole {
		t.Fatalf("a text of %d bytes was cut", maxBotSignsBytes)
	}
	one := &agentv1.WAFDecisionEvent{BotSigns: whole + "a"}
	capBotFields(one)
	if one.BotSigns != "" {
		t.Fatalf("one sign longer than the bound left %d bytes", len(one.BotSigns))
	}
}

// Every text of a decision has a bound, one that a later version adds too, and an ordinary decision stays as it is.
func TestDecisionTextIsBoundedAtIngest(t *testing.T) {
	long := strings.Repeat("é", 1<<20)
	dec := &agentv1.WAFDecisionEvent{RequestHeaders: map[string]string{}}
	m := dec.ProtoReflect()
	for i := range m.Descriptor().Fields().Len() {
		if fd := m.Descriptor().Fields().Get(i); fd.Kind() == protoreflect.StringKind && !fd.IsList() && !fd.IsMap() {
			m.Set(fd, protoreflect.ValueOfString(long))
		}
	}
	for i := range 100 {
		dec.Categories = append(dec.Categories, long)
		dec.RequestHeaders[fmt.Sprintf("X-Name-%d", i)] = long
	}
	dec.RequestHeaders[long] = "a"
	m.SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 900, protowire.BytesType), long))
	redactDecisionAtIngest(dec)
	if size := proto.Size(dec); size > 192<<10 {
		t.Fatalf("a decision of %d bytes was kept", size)
	}
	if len(dec.RequestHeaders) == 0 || len(dec.Uri) == 0 || !utf8.ValidString(dec.Uri) {
		t.Fatalf("%d headers and an address of %d bytes", len(dec.RequestHeaders), len(dec.Uri))
	}

	// The memory of a map does not shrink with its entries.
	crowd := &agentv1.WAFDecisionEvent{RequestHeaders: map[string]string{}}
	for i := range 200_000 {
		crowd.RequestHeaders[strconv.Itoa(i)] = ""
	}
	redactDecisionAtIngest(crowd)
	if len(crowd.RequestHeaders) != 0 {
		t.Fatalf("%d headers were kept", len(crowd.RequestHeaders))
	}
	named := &agentv1.WAFDecisionEvent{MatchSource: "header:X-Zone", RequestHeaders: map[string]string{"X-Zone": "<script>"}}
	for i := range 20 {
		named.RequestHeaders[fmt.Sprintf("X-Name-%d", i)] = strings.Repeat("a", 4<<10)
	}
	before := reflect.ValueOf(named.RequestHeaders).Pointer()
	boundDecision(named)
	if named.RequestHeaders["X-Zone"] != "<script>" || len(named.RequestHeaders) > 8 || reflect.ValueOf(named.RequestHeaders).Pointer() == before {
		t.Fatalf("kept %d headers, X-Zone %q", len(named.RequestHeaders), named.RequestHeaders["X-Zone"])
	}

	plain := &agentv1.WAFDecisionEvent{
		Uri: "/shop?page=2", QueryParams: "page=2", Host: "shop.example", UserAgent: "Mozilla/5.0", MatchDetail: "xss:tag",
		Categories: []string{"xss"}, RequestHeaders: map[string]string{"Accept": "text/html"}, RequestBody: "a=1",
	}
	want := proto.Clone(plain)
	boundDecision(plain)
	if !proto.Equal(plain, want) {
		t.Fatalf("an ordinary decision was changed: %v", plain)
	}
}
