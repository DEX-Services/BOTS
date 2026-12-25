package futuresv2wire

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestBotMakerRosterPlanBytesScopeV1(t *testing.T) {
	h := modeFixtureHashV3("a")
	p := modeFixturePlanV3(t)
	p.Intent.PostOnly = true
	p.Intent.TimeInForce = "GTC"
	p.Intent.ReduceOnly = false
	p.Intent.LotID = ""
	p.Intent.LotSide = ""
	p.Intent.LotQtyRaw = 0
	p.Intent.LotVersion = 0
	p.Fills = []OwnerModeFillV3{}
	p.Remainder = nil
	p.MatchableQtyRaw = 0
	p.BestOpposingPriceRaw = 0
	p.RefusalReason = ""
	var e error
	p.IntentSHA256, e = OwnerModeIntentDigestV3(p.Intent)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := EncodeOwnerModePlanV3(p)
	if e != nil {
		t.Fatal(e)
	}
	i := p.Intent
	ph := ownerModeDigestV3(plan)
	scope := BotMakerRosterScopeV1{ReaderApprovalRef: "roster-reader", BotID: "bot", OwnerID: i.OwnerID, BotSpecSHA256: h, RootSHA256: h, RosterSHA256: h, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, LeaseSHA256: h}
	entry := BotMakerRosterEntryV1{OrderID: i.OrderID, ClientID: i.ClientID, ChildPlanID: h, CycleBindingSHA256: h, PlanSHA256: ph, GrantEvidenceSHA256: h}
	raw := func(x any) json.RawMessage {
		b, e := json.Marshal(x)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	order := BotMakerOrderReadV1{Scope: raw(entry), State: "OPEN", OrderType: "LIMIT", Side: i.Side, PriceRaw: i.LimitPriceRaw, MaxPriceRaw: i.MaxPriceRaw, Leverage: i.Leverage, QtyRaw: i.QtyRaw, RemainingRaw: i.QtyRaw, OrderVersion: 1, OriginalOutcomeSHA256: h, OriginalTxSHA256: h,
		OriginalPostSourceSequence: 2, OriginalPostBookSequence: 2, OriginalPostSourceSHA256: h, OriginalPostBookSHA256: h, MakerFills: []json.RawMessage{}, Terminal: json.RawMessage(`{"kind":"NONE"}`)}
	roster := BotMakerRosterReadV1{Version: 1, BotMakerRosterScopeV1: scope, CurrentSourceSequence: 3, CurrentBookSequence: 3, CurrentSourceSHA256: h, CurrentBookSHA256: h, ReadExpiresUnix: 110, Orders: []json.RawMessage{raw(order)}}
	rosterRaw := raw(roster)
	item := botMakerRosterPlanItemRawV1{Kind: "OPEN", PlanSHA256: ph, PlanBytes: base64.StdEncoding.EncodeToString(plan)}
	b := botMakerRosterPlanBytesRawV1{Version: 1, PlanReaderApprovalRef: "plan-reader", RosterReaderApprovalRef: scope.ReaderApprovalRef, RosterSHA256: scope.RosterSHA256, RosterReaderSHA256: ownerModeDigestV3(rosterRaw), PlanReadExpiresUnix: 109, Plans: []json.RawMessage{raw(item)}}
	v, e := DecodeBotMakerRosterPlanBytesV1(raw(b), rosterRaw, scope, "plan-reader", 100)
	if e != nil || len(v.Plans) != 1 || ownerModeDigestV3(v.Plans[0].Plan) != ph {
		t.Fatal("exact original plan-byte scope", e)
	}
	for name, mut := range map[string]func(*botMakerRosterPlanBytesRawV1){
		"omission": func(x *botMakerRosterPlanBytesRawV1) { x.Plans = []json.RawMessage{} },
		"extra":    func(x *botMakerRosterPlanBytesRawV1) { x.Plans = append([]json.RawMessage{raw(item)}, raw(item)) },
		"changed-bytes": func(x *botMakerRosterPlanBytesRawV1) {
			q := item
			q.PlanBytes = base64.StdEncoding.EncodeToString(append(append([]byte(nil), plan...), 'x'))
			x.Plans = []json.RawMessage{raw(q)}
		},
		"wrong-approval":      func(x *botMakerRosterPlanBytesRawV1) { x.PlanReaderApprovalRef = "other" },
		"wrong-roster-reader": func(x *botMakerRosterPlanBytesRawV1) { x.RosterReaderSHA256 = modeFixtureHashV3("e") },
		"expired":             func(x *botMakerRosterPlanBytesRawV1) { x.PlanReadExpiresUnix = 100 },
		"extends-roster":      func(x *botMakerRosterPlanBytesRawV1) { x.PlanReadExpiresUnix = 111 },
	} {
		t.Run(name, func(t *testing.T) {
			x := b
			mut(&x)
			if _, e := DecodeBotMakerRosterPlanBytesV1(raw(x), rosterRaw, scope, "plan-reader", 100); e == nil {
				t.Fatal("unscoped plan byte proof")
			}
		})
	}
}
