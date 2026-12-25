package futuresv2wire

import "encoding/json"

// Only an opaque independently verified roster can expose its closed
// public-shape correlation. Raw native plans/receipts remain private.
type VerifiedBotMakerOrderV1 struct {
	Entry                                                                                       BotMakerRosterEntryV1
	State, OrderType, Side                                                                      string
	PriceRaw, MaxPriceRaw, Leverage, QtyRaw, FilledRaw, RemainingRaw, CanceledRaw, OrderVersion int64
	OriginalOutcomeSHA256                                                                       string
	MakerFillCount                                                                              int
	Cancel                                                                                      *BotMakerCancelV1
}

func (v VerifiedBotMakerRosterV1) ClosedOrders() ([]VerifiedBotMakerOrderV1, int64, bool) {
	raw, expiry, ok := v.Reader()
	if !ok {
		return nil, 0, false
	}
	r, e := DecodeBotMakerRosterV1(raw)
	if e != nil {
		return nil, 0, false
	}
	out := make([]VerifiedBotMakerOrderV1, 0, len(r.Orders))
	for _, b := range r.Orders {
		o, e := decodeBotMakerOrderV1(b)
		if e != nil {
			return nil, 0, false
		}
		var s BotMakerRosterEntryV1
		if json.Unmarshal(o.Scope, &s) != nil {
			return nil, 0, false
		}
		x := VerifiedBotMakerOrderV1{Entry: s, State: o.State, OrderType: o.OrderType, Side: o.Side, PriceRaw: o.PriceRaw, MaxPriceRaw: o.MaxPriceRaw, Leverage: o.Leverage, QtyRaw: o.QtyRaw, FilledRaw: o.FilledRaw, RemainingRaw: o.RemainingRaw, CanceledRaw: o.CanceledRaw, OrderVersion: o.OrderVersion, OriginalOutcomeSHA256: o.OriginalOutcomeSHA256, MakerFillCount: len(o.MakerFills)}
		if o.OrderType == "LIMIT" && o.State == "CANCELED" {
			var c BotMakerCancelV1
			if json.Unmarshal(o.Terminal, &c) != nil {
				return nil, 0, false
			}
			x.Cancel = &c
		}
		out = append(out, x)
	}
	return out, expiry, true
}
