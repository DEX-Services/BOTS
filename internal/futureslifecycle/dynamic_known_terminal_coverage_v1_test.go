package futureslifecycle

import (
	w "github.com/dex/bots/internal/futuresv2wire"
	"testing"
	"time"
)

// Synthetic local assembly fixture only. The actual provider must obtain
// each independently signed native roster observation; no signer, DB,
// live worker or terminal authority is asserted by these marker tests.
func TestKnownDynamicTerminalCoverageCompleteOnlyV1(t *testing.T) {
	b, j, r, m := dynamicFixtureV1(t, "futures_grid", map[string]string{"marginMode": "ISOLATED", "lowerPrice": "90", "upperPrice": "110", "grids": "2", "leverage": "5"})
	candidate, e := planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{})
	if e != nil {
		t.Fatal(e)
	}
	j, e = ApplyDynamicCandidateV1(b, j, candidate, time.UnixMilli(105100))
	if e != nil {
		t.Fatal(e)
	}
	j = completeDynamicFixtureV1(t, b, j, 106000)
	for k := range j.Cycles[0].Child.Entries {
		q := &j.Cycles[0].Child.Entries[k]
		q.NativePlanSHA = modeHash(string(rune('a' + k)))
		q.NativeOutcomeSHA = modeHash(string(rune('c' + k)))
		q.OpeningDirectSHA = q.NativeOutcomeSHA
	}
	r.DrainSHA256 = modeHash("f")
	j.WorkerRuns[0] = r
	j.Revision++
	scope := DynamicStoreScopeV1{BotID: j.BotID, Owner: j.Owner, RootID: j.ID, WorkerID: r.WorkerID, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WorkerGeneration: r.Generation}
	m.m.BotID, m.m.OwnerID, m.m.SpecSHA256, m.m.DynamicID = j.BotID, j.Owner, j.SpecSHA, j.ID
	m.m.WorkerID, m.m.WorkerGeneration, m.m.WorkerLeaseSHA256 = r.WorkerID, r.Generation, r.WorkerLeaseSHA256
	m.m.ReleaseRef, m.m.ReleaseEpoch, m.m.Symbol = j.ReleaseRef, j.ReleaseEpoch, j.Symbol
	m.m.WriterID, m.m.WriterGeneration, m.m.WriterLeaseSHA256 = r.WriterID, r.WriterGeneration, r.WriterLeaseSHA256
	m.m.CheckpointRef = "checkpoint"
	m.m.SourceSHA256 = modeHash("a")
	m.m.BookSHA256 = modeHash("b")
	m.m.SourceSequence = 4
	m.m.BookSequence = 3
	now := time.Unix(107, 0)
	expected, e := collectKnownDynamicTerminalV1(j, scope, r, now)
	if e != nil || len(expected) != 2 {
		t.Fatal("complete known initiated roster", e)
	}
	var batches []verifiedDynamicMakerRosterV1
	for _, x := range expected {
		req, _, e := dynamicMakerRosterRequestV1(j, scope, r, m, []string{x.Expected.Entry.OrderID}, now)
		if e != nil {
			t.Fatal(e)
		}
		s := x.spec
		row := w.VerifiedBotMakerOrderV1{Entry: x.Expected.Entry, State: "FILLED", OrderType: s.OrderType, Side: s.Side, PriceRaw: s.LimitPriceRaw, MaxPriceRaw: s.MaxPriceRaw, Leverage: s.Leverage, QtyRaw: s.QtyRaw, FilledRaw: s.QtyRaw, OrderVersion: 2, OriginalOutcomeSHA256: x.OriginalOutcomeSHA256, MakerFillCount: 1}
		batches = append(batches, verifiedDynamicMakerRosterV1{rows: []w.VerifiedBotMakerOrderV1{row}, proofSHA: modeHash("d"), expiry: 118000, request: req})
	}
	v, e := assembleKnownDynamicTerminalV1(j, scope, r, m, batches, now)
	if e != nil || !validDigest(v.proofSHA) || len(v.entries) != 2 || v.expiryMillis != 118000 || v.revision != j.Revision {
		t.Fatal("exact known terminal assembly", e)
	}
	for name, mut := range map[string]func([]verifiedDynamicMakerRosterV1) []verifiedDynamicMakerRosterV1{
		"missing":   func(x []verifiedDynamicMakerRosterV1) []verifiedDynamicMakerRosterV1 { return x[:1] },
		"duplicate": func(x []verifiedDynamicMakerRosterV1) []verifiedDynamicMakerRosterV1 { x[1] = x[0]; return x },
		"extra":     func(x []verifiedDynamicMakerRosterV1) []verifiedDynamicMakerRosterV1 { return append(x, x[0]) },
		"mixed-head": func(x []verifiedDynamicMakerRosterV1) []verifiedDynamicMakerRosterV1 {
			x[1].request.BookSHA256 = modeHash("e")
			return x
		},
		"expired": func(x []verifiedDynamicMakerRosterV1) []verifiedDynamicMakerRosterV1 { x[1].expiry = 107000; return x },
		"open": func(x []verifiedDynamicMakerRosterV1) []verifiedDynamicMakerRosterV1 {
			x[1].rows[0].State = "OPEN"
			return x
		},
		"canceled-without-native-proof": func(x []verifiedDynamicMakerRosterV1) []verifiedDynamicMakerRosterV1 {
			x[1].rows[0].State = "CANCELED"
			x[1].rows[0].CanceledRaw = x[1].rows[0].QtyRaw
			x[1].rows[0].FilledRaw = 0
			return x
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := append([]verifiedDynamicMakerRosterV1(nil), batches...)
			for k := range q {
				q[k].rows = append([]w.VerifiedBotMakerOrderV1(nil), q[k].rows...)
			}
			if _, e := assembleKnownDynamicTerminalV1(j, scope, r, m, mut(q), now); e == nil {
				t.Fatal("partial/unproved aggregate accepted")
			}
		})
	}
	missing := j
	missing.Cycles = append([]DynamicCycleV1(nil), j.Cycles...)
	missing.Cycles[0].Child.Entries = append([]ModeEntryV3(nil), j.Cycles[0].Child.Entries...)
	missing.Cycles[0].Child.Entries[0].OpeningRecoverySHA = ""
	if _, e := collectKnownDynamicTerminalV1(missing, scope, r, now); e == nil {
		t.Fatal("unknown original treated as terminal")
	}
	en := missing.Cycles[0].Child.Entries[0]
	missing.Cycles[0].Child.Entries[0] = ModeEntryV3{ClientID: en.ClientID, OrderID: en.OrderID}
	if known, e := collectKnownDynamicTerminalV1(missing, scope, r, now); e != nil || len(known) != 1 {
		t.Fatal("unattempted slot not properly distinguished", e)
	}
	en = missing.Cycles[0].Child.Entries[1]
	missing.Cycles[0].Child.Entries[1] = ModeEntryV3{ClientID: en.ClientID, OrderID: en.OrderID}
	if _, e := collectKnownDynamicTerminalV1(missing, scope, r, now); e == nil {
		t.Fatal("empty local journal treated as negative native proof")
	}
}
