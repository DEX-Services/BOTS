package futureslifecycle

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/dex/bots/internal/models"
)

func TestDurablePlanAndUnknownReconciliation(t *testing.T) {
	b := &models.Bot{ID: "synthetic-bot", UserID: "synthetic-owner", Market: models.Futures, Symbol: "BTC-BI2XUSD", Strategy: "grid", Investment: "100", Config: map[string]string{"grids": "2"}}
	orders := []OrderSpec{{Side: "BUY", PriceRaw: 100, QtyRaw: 10, Leverage: 2}, {Side: "SELL", PriceRaw: 120, QtyRaw: 10, Leverage: 2}}
	j, e := New(b, "synthetic-release", 1, orders)
	if e != nil || j.Validate(b) != nil {
		t.Fatalf("prepare: %v", e)
	}
	replay, e := New(b, "synthetic-release", 1, orders)
	if e != nil || !reflect.DeepEqual(j, replay) || j.Entries[0].ClientID == j.Entries[1].ClientID {
		t.Fatal("non-deterministic or duplicate order identities")
	}
	changed := append([]OrderSpec(nil), orders...)
	changed[0].QtyRaw++
	other, _ := New(b, "synthetic-release", 1, changed)
	if SamePlan(j, other) {
		t.Fatal("changed immutable spec accepted as same plan")
	}
	mutated := *b
	mutated.Investment = "101"
	if j.Validate(&mutated) == nil {
		t.Fatal("changed bot specification accepted")
	}
	j, e = Advance(b, j, Change{Index: 0, Attempt: true})
	if e != nil || j.Revision != 2 {
		t.Fatalf("attempt: %v", e)
	}
	for _, index := range []int{0, 1} {
		if _, e := Advance(b, j, Change{Index: index, Attempt: true}); !errors.Is(e, ErrUnknown) {
			t.Fatal("unknown outcome permits another attempt")
		}
	}
	obs := OpeningObservation{ReleaseRef: j.Plan.ReleaseRef, ReleaseEpoch: j.Plan.ReleaseEpoch, Account: b.UserID, Symbol: b.Symbol, ClientID: j.Entries[0].ClientID,
		OrderID: ownedOrderID(j.Plan, j.Entries[0].ClientID), Status: "PARTIALLY_FILLED", QuantityRaw: 10, FilledRaw: 3}
	bad := obs
	bad.Account = "other"
	if _, e := Advance(b, j, Change{Index: 0, Opening: &bad}); e == nil {
		t.Fatal("wrong owner evidence accepted")
	}
	bad = obs
	bad.OrderID = ownedOrderID(j.Plan, j.Entries[1].ClientID)
	if _, e := Advance(b, j, Change{Index: 0, Opening: &bad}); e == nil {
		t.Fatal("well formed but different canonical order ID accepted")
	}
	j, e = Advance(b, j, Change{Index: 0, Opening: &obs})
	if e != nil || j.Revision != 3 {
		t.Fatalf("opening evidence: %v", e)
	}
	replay, e = Advance(b, j, Change{Index: 0, Opening: &obs})
	if e != nil || !reflect.DeepEqual(j, replay) {
		t.Fatal("identical evidence replay changed journal")
	}
	if _, e := Advance(b, j, Change{Index: 1, Attempt: true}); !errors.Is(e, ErrUnknown) {
		t.Fatal("unverified opening observation released next order")
	}

	cancel := CancelRequest{ExpectedVersion: 7, ConsentDigest: strings.Repeat("b", 64), CommandDigest: strings.Repeat("c", 64)}
	j, e = Advance(b, j, Change{Index: 0, CancelRequest: &cancel})
	if e != nil || j.Revision != 4 {
		t.Fatalf("propose exact cancellation: %v", e)
	}
	wrong := cancel
	wrong.ExpectedVersion++
	if _, e := Advance(b, j, Change{Index: 0, CancelRequest: &wrong}); e == nil {
		t.Fatal("changed expected order version accepted")
	}
	c := j.Entries[0].Cancel
	v := CancelObservation{ReleaseRef: j.Plan.ReleaseRef, ReleaseEpoch: j.Plan.ReleaseEpoch, Account: b.UserID, Symbol: b.Symbol, OrderID: c.OrderID, IntentID: c.IntentID,
		ConsentDigest: c.ConsentDigest, CommandDigest: c.CommandDigest, WriterGeneration: 1, Version: 8, EffectID: c.EffectID, Status: "applied", QtyRaw: 10,
		FilledBeforeRaw: 4, FilledAfterRaw: 4, OpenHoldBeforeRaw: 8, ReleasedRaw: 8, PositionHoldBeforeRaw: 4, PositionHoldAfterRaw: 4, WalletTotalBeforeRaw: 15, WalletTotalAfterRaw: 15}
	for _, change := range []func(*CancelObservation){
		func(v *CancelObservation) { v.Version++ }, func(v *CancelObservation) { v.EffectID = "cancel-v2-" + strings.Repeat("d", 64) },
		func(v *CancelObservation) { v.ReleasedRaw-- }, func(v *CancelObservation) { v.WalletTotalAfterRaw++ }, func(v *CancelObservation) { v.FilledAfterRaw++ },
		func(v *CancelObservation) { v.Account = "another" }, func(v *CancelObservation) { v.CommandDigest = strings.Repeat("e", 64) },
	} {
		bad := v
		change(&bad)
		if _, e := Advance(b, j, Change{Index: 0, Cancellation: &bad}); e == nil {
			t.Fatal("inconsistent cancellation evidence accepted")
		}
	}
	j, e = Advance(b, j, Change{Index: 0, Cancellation: &v})
	if e != nil || j.Revision != 5 || j.Validate(b) != nil {
		t.Fatalf("terminal-shaped evidence journal: %v", e)
	}
	replay, e = Advance(b, j, Change{Index: 0, Cancellation: &v})
	if e != nil || !reflect.DeepEqual(j, replay) {
		t.Fatal("cancel observation replay changed journal")
	}
	if _, e := Advance(b, j, Change{Index: 1, Attempt: true}); !errors.Is(e, ErrUnknown) {
		t.Fatal("cancel-shaped evidence grants execution authority")
	}
	tampered := j
	tampered.Revision++
	if tampered.Validate(b) == nil {
		t.Fatal("invalid revision accepted")
	}
}

func TestLocalPlanScopeAndDigestBounds(t *testing.T) {
	b := &models.Bot{ID: "synthetic", UserID: "owner", Market: models.Futures, Symbol: "BTC-BI2XUSD"}
	for _, symbol := range []string{"BI2X-BI2XUSD", "BTC-USDT", "UNLISTED-BI2XUSD"} {
		v := *b
		v.Symbol = symbol
		if _, err := New(&v, "release", 1, []OrderSpec{{Side: "BUY", PriceRaw: 1, QtyRaw: 1, Leverage: 1}}); err == nil {
			t.Fatalf("unsupported ordinary symbol %s accepted", symbol)
		}
	}
	if _, err := New(b, "release", 1, []OrderSpec{{Side: "BUY", PriceRaw: 1, QtyRaw: 1, Leverage: 101}}); err == nil {
		t.Fatal("outside held transport leverage bound accepted")
	}
	for _, v := range []string{strings.Repeat("0", 64), strings.Repeat("a", 65), strings.Repeat("A", 64), strings.Repeat("g", 64), ""} {
		if validDigest(v) {
			t.Fatal("invalid digest accepted")
		}
	}
}
