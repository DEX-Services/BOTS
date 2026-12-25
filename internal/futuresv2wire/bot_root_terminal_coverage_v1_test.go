package futuresv2wire

import (
	"encoding/json"
	"testing"
)

func TestBotRootTerminalCoverageReaderScopeV1(t *testing.T) {
	h := modeFixtureHashV3("a")
	h2 := modeFixtureHashV3("b")
	scope := BotRootTerminalScopeV1{ReaderApprovalRef: "root-approval", BotID: "bot", OwnerID: "owner", BotSpecSHA256: h, RootSHA256: h, RootRosterSHA256: h2, ReleaseRef: "rel", ReleaseEpoch: 1, Symbol: "BTC-BI2XUSD", WriterID: "writer", WriterGeneration: 1, LeaseSHA256: h}
	s := BotRootTerminalEntryV1{BotMakerRosterEntryV1: BotMakerRosterEntryV1{OrderID: OwnerModeOrderIDV3(scope.Symbol, scope.ReleaseRef, scope.OwnerID, "client"), ClientID: "client", ChildPlanID: h, CycleBindingSHA256: h, PlanSHA256: h, GrantEvidenceSHA256: h}, OriginalOutcomeSHA256: h2}
	raw := func(x any) json.RawMessage {
		b, e := json.Marshal(x)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	o := BotRootTerminalOrderReadV1{Scope: raw(s), State: "FILLED", OrderType: "LIMIT", Side: "LONG", PriceRaw: 100, MaxPriceRaw: 100, Leverage: 5, QtyRaw: 10, FilledRaw: 10, OrderVersion: 2, OriginalTxSHA256: h}
	r := BotRootTerminalReadV1{Version: 1, BotRootTerminalScopeV1: scope, CurrentSourceSequence: 3, CurrentBookSequence: 3, CurrentSourceSHA256: h, CurrentBookSHA256: h, ReadExpiresUnix: 110, OpeningCount: 1, Orders: []json.RawMessage{raw(o)}}
	if _, e := DecodeBotRootTerminalReadV1(raw(r)); e != nil {
		t.Fatal("positive terminal shape", e)
	}
	for name, mut := range map[string]func(*BotRootTerminalReadV1){
		"omitted":            func(q *BotRootTerminalReadV1) { q.OpeningCount = 2 },
		"duplicate":          func(q *BotRootTerminalReadV1) { q.OpeningCount = 2; q.Orders = append(q.Orders, raw(o)) },
		"unaccounted-cancel": func(q *BotRootTerminalReadV1) { q.CancelCount = 1 },
		"still-open": func(q *BotRootTerminalReadV1) {
			x := o
			x.State = "OPEN"
			x.FilledRaw = 0
			x.RemainingRaw = 10
			q.Orders = []json.RawMessage{raw(x)}
		},
		"not-full": func(q *BotRootTerminalReadV1) {
			x := o
			x.FilledRaw = 9
			x.CanceledRaw = 1
			q.Orders = []json.RawMessage{raw(x)}
		},
		"overflow": func(q *BotRootTerminalReadV1) { q.OpeningCount = 1025 },
		"unbound-cancel": func(q *BotRootTerminalReadV1) {
			x := o
			x.State = "CANCELED"
			x.FilledRaw = 0
			x.CanceledRaw = 10
			q.Orders = []json.RawMessage{raw(x)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := r
			mut(&q)
			if _, e := DecodeBotRootTerminalReadV1(raw(q)); e == nil {
				t.Fatal("unproved terminal coverage accepted")
			}
		})
	}
	if _, e := VerifyBotRootTerminalCoverageV1(BotRootTerminalCoveragePinV1{}, BotRootTerminalCoverageInputsV1{Reader: raw(r)}, nil, nil, 1); e == nil {
		t.Fatal("unsigned root reader promoted")
	}
}
