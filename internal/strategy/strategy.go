// Package strategy defines the bot strategy interface, the registry of
// create-able strategies, and the shared runtime state + accounting helpers
// every strategy uses.
//
// A Strategy is a single bot instance's brain. The runtime calls OnTick on
// every market-data wake for the bot's symbol; the strategy inspects the
// latest price, detects fills of its own resting orders, and places/cancels
// orders against the matching engine on behalf of the user. All mutable state
// lives in State, which the runtime periodically persists to Postgres so a
// crash or restart resumes the bot in place.
package strategy

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/dex/bots/internal/engine"
	"github.com/dex/bots/internal/index"
	"github.com/dex/bots/internal/marketdata"
	"github.com/dex/bots/internal/models"
	"github.com/shopspring/decimal"
)

// Deps is everything a strategy needs on a tick. The runtime fills MD with the
// latest market-data snapshot for the bot's symbol before each OnTick call.
type Deps struct {
	Engine  *engine.Client
	Account string
	Bot     *models.Bot
	MD      marketdata.Snapshot
	// Index is the external index-price snapshot for the bot's base asset,
	// filled by the runtime. Used by market-maker bots to quote around the real
	// market price instead of the (circular) engine book mid. Zero-value
	// (Fresh=false) when no index reader is configured.
	Index index.Snapshot
	// Lot/Tick are the engine's quantity/price granularity for the bot's
	// symbol, looked up once at Start and reused for every tick. The engine
	// rejects any order whose quantity isn't an exact multiple of Lot, so
	// every strategy that computes its own order size (grid, DCA, TWAP) must
	// round DOWN to Lot before calling SubmitOrder — market-maker already did
	// this (see marketmaker.go's snapQty); grid/DCA/TWAP did not, which made
	// them fail every single order on any symbol where investment/price
	// arithmetic doesn't happen to land on an exact multiple of Lot (i.e.
	// virtually always). Zero means "unknown, don't round" (e.g. symbol not
	// found in symbol_configs) — callers should treat that as "can't safely
	// trade" rather than silently submitting an unrounded quantity.
	Lot  decimal.Decimal
	Tick decimal.Decimal
	// MaxQuantity is the engine's per-order quantity ceiling for the symbol
	// (symbol_configs.max_quantity, "0" = unknown/uncapped). The engine
	// rejects any order above it wholesale — and a market-maker ladder is
	// all-or-nothing, so one oversized level killed the desk's ENTIRE
	// requote forever (observed on DOGE: low unit price + large budget →
	// per-level qty in the millions vs a 1,000,000 cap).
	MaxQuantity decimal.Decimal
}

// Strategy is the interface every bot strategy implements.
type Strategy interface {
	Init(ctx context.Context, deps Deps) error
	OnTick(ctx context.Context, deps Deps) error
	OnStop(ctx context.Context, deps Deps) error
	Snapshot() State
	Restore(s State)
}

// State is the persisted runtime state of a bot. Fields unused by a given
// strategy stay zero/empty. Stored as JSONB in the bots table.
type State struct {
	OpenOrders      map[string]OrderRef `json:"openOrders"`
	BaseHeld        string              `json:"baseHeld"`
	QuoteCost       string              `json:"quoteCost"`
	RealizedPnL     string              `json:"realizedPnl"`
	MatchedTrades   int                 `json:"matchedTrades"`
	TradeTimes      []int64             `json:"tradeTimes"`
	ExecutionEquity bool                `json:"executionEquity,omitempty"`
	Equity          []EquityPoint       `json:"equity"`
	LastBuyMs       int64               `json:"lastBuyMs"`
	SlicesDone      int                 `json:"slicesDone"`
	NextSliceMs     int64               `json:"nextSliceMs"`
	AvgEntry        string              `json:"avgEntry"`
	InitDone        bool                `json:"initDone"`
	// QuoteHeld, BaseAtInit, and QuoteAtInit are market-maker-only: the desk's
	// current quote-asset (e.g. USDT) balance, and the base/quote quantities
	// snapshotted the moment the bot last started (Init). P/L for a
	// market-maker desk is quantity-based, not mark-to-market: it does not
	// matter whether the index price moved, only whether the desk ended up
	// holding more or less of each asset than it started with this run. See
	// marketMaker.sampleEquity.
	QuoteHeld   string `json:"quoteHeld,omitempty"`
	BaseAtInit  string `json:"baseAtInit,omitempty"`
	QuoteAtInit string `json:"quoteAtInit,omitempty"`
	// ContractPositions is options_market_maker-only: signed held quantity
	// per option instrument symbol (positive = net long from filled buys,
	// negative = net short from filled sells). Unlike marketMaker's single
	// BaseHeld, this strategy holds simultaneously across many independent
	// contracts, so it needs a per-symbol map instead of one running total.
	// Used to compute netDelta for inventory-skewed quoting.
	ContractPositions map[string]string `json:"contractPositions,omitempty"`
	// LastOrderError and ConsecutiveOrderFails track order-submission
	// failures that a strategy would otherwise just log and silently retry
	// forever (e.g. every SubmitOrder call rejected by the engine for an
	// undersized/unrounded quantity — confirmed live: a bot sat at
	// status=running with matchedTrades=0 for the entire test run, no
	// visible indication anything was wrong). Grid/DCA/TWAP's OnTick calls
	// recordOrderFailure on a failed SubmitOrder and recordOrderSuccess on a
	// real fill; once ConsecutiveOrderFails crosses
	// maxConsecutiveOrderFailures, OnTick returns the error instead of nil,
	// which feeds the runtime's existing tick-error-halt machinery
	// (runtime.go's maxConsecutiveErrors) and surfaces a real Bot.error to
	// the user instead of a permanently-silent no-op.
	LastOrderError        string `json:"lastOrderError,omitempty"`
	ConsecutiveOrderFails int    `json:"consecutiveOrderFails,omitempty"`
}

// maxConsecutiveOrderFailures bounds how many back-to-back failed order
// attempts a strategy tolerates before surfacing the failure as a real
// OnTick error (see State.ConsecutiveOrderFails's doc comment). A few
// retries absorb a transient blip (engine restart, momentary rate limit);
// beyond that it's almost certainly a deterministic config problem (wrong
// lot size, undersized investment) that will never self-resolve.
const maxConsecutiveOrderFailures = 5

// recordOrderFailure tracks a failed SubmitOrder call and reports whether
// the strategy should now surface this as a real OnTick error.
func (s *State) recordOrderFailure(err error) bool {
	s.LastOrderError = err.Error()
	s.ConsecutiveOrderFails++
	return s.ConsecutiveOrderFails >= maxConsecutiveOrderFailures
}

// recordOrderSuccess clears the failure streak after a real fill.
func (s *State) recordOrderSuccess() {
	s.LastOrderError = ""
	s.ConsecutiveOrderFails = 0
}

// OrderRef is a tracked resting order placed by the bot.
type OrderRef struct {
	OrderID string `json:"orderId"`
	Side    string `json:"side"`
	Price   string `json:"price"`
	Qty     string `json:"qty"`
	Level   int    `json:"level"`
	Kind    string `json:"kind"`
	// AppliedFilled is how much of this order the strategy has already accounted
	// into inventory/PnL. Fills are applied as deltas (engine-reported filled
	// minus this), so partial fills accumulate correctly and a vanished order is
	// never double-counted or assumed fully filled.
	AppliedFilled string `json:"appliedFilled"`
}

// EquityPoint is one timestamped equity sample for drawdown calculation.
type EquityPoint struct {
	Ms  int64  `json:"ms"`
	Val string `json:"val"`
}

// newState returns a zero-valued State with decimal fields initialised.
func newState() State {
	return State{
		OpenOrders:  map[string]OrderRef{},
		BaseHeld:    "0",
		QuoteCost:   "0",
		RealizedPnL: "0",
		AvgEntry:    "0",
	}
}

// newStatePtr returns a pointer to a fresh state.
func newStatePtr() *State { s := newState(); return &s }

// dec parses a decimal, returning zero on error (defensive; configs are
// validated up front so this should never fire at runtime).
func dec(s string) decimal.Decimal {
	d, _ := decimal.NewFromString(s)
	return d
}

// snapToLot rounds a computed order quantity DOWN to the symbol's lot size —
// the engine rejects any order whose quantity isn't an exact multiple of it.
// A zero/unknown lot passes qty through unchanged (see Deps.Lot's doc
// comment): grid, DCA, and TWAP all call this on their computed quantity
// before SubmitOrder, matching the rounding market-maker's own snapQty method
// already applied — without it, virtually every real config produces a
// quantity that isn't an exact multiple of lot size, and every order attempt
// fails forever with "quantity X not a multiple of lot size Y".
func snapToLot(qty, lot decimal.Decimal) decimal.Decimal {
	if lot.IsZero() {
		return qty
	}
	return qty.Div(lot).Floor().Mul(lot)
}

// isTerminalOrderStatus reports whether an engine order status means the order
// can no longer be matched, and so that its reported filled quantity is final.
// Mirrors the matching engine's own models.Order.IsTerminal.
//
// This distinction matters because the engine's GET /order/status answers from
// its durable Postgres record once an order has left the live book, and that
// record is maintained by an async writer — an order that just filled reports
// found=true with a stale status=OPEN/filled=0 row for a window afterwards.
// Callers must only finalize (account the fill, stop tracking the order) on a
// terminal status; a non-terminal one means "not written yet, ask again".
//
// Fails CLOSED: an unrecognised status is treated as non-terminal, so a new
// engine status added later causes a harmless extra reconcile rather than a
// silently dropped fill.
func isTerminalOrderStatus(status string) bool {
	switch status {
	case "FILLED", "CANCELLED", "REJECTED", "EXPIRED":
		return true
	}
	return false
}

// registry maps strategy key -> factory. Factories validate the bot's config.
var registry = map[string]func(bot *models.Bot) (Strategy, error){
	"spot_grid":            newGrid,
	"futures_grid":         newGrid,
	"spot_dca":             newDCA,
	"futures_dca":          newDCA,
	"futures_twap":         newTWAP,
	"market_maker":         newMarketMaker,
	"options_market_maker": newOptionsMarketMaker,
}

// availableStrategies is the ordered list of strategy keys, including the
// "coming soon" ones (with available=false) so the UI can render every card.
var availableStrategies = map[string]bool{
	"spot_grid": true, "futures_grid": true, "spot_dca": true,
	"futures_dca": true, "futures_twap": true, "market_maker": true,
	// options_market_maker: false — DISABLED (2026-09-11 product decision:
	// crypto spot/futures only for the current launch). This is the real
	// enforcement point Build() checks; Templates()'s Available:false above
	// only controls what the create-bot UI shows, so both had to change.
	// The factory (newOptionsMarketMaker) stays registered above, untouched.
	"options_market_maker": false,
}

// Build constructs a strategy for a bot, validating its configuration.
func Build(bot *models.Bot) (Strategy, error) {
	factory, ok := registry[bot.Strategy]
	if !ok {
		return nil, fmt.Errorf("unknown strategy %q", bot.Strategy)
	}
	if !availableStrategies[bot.Strategy] {
		return nil, fmt.Errorf("strategy %q is not available yet", bot.Strategy)
	}
	return factory(bot)
}

// IsAvailable reports whether a strategy key can be created right now.
func IsAvailable(key string) bool { return availableStrategies[key] }

// Templates returns all strategy templates (available + coming-soon) for the
// create-bot UI, in the order the frontend already renders them.
func Templates() []models.Template {
	return []models.Template{
		{Key: "spot_grid", Title: "Spot Grid", Desc: "Buy low and sell high with 24/7 range trading.", Category: "Spot", Available: true, Params: gridParams(true)},
		{Key: "futures_grid", Title: "Futures Grid", Desc: "Automate long and short futures grids.", Category: "Futures", Available: true, Params: gridParams(false)},
		{Key: "position_snowball", Title: "Position Snowball", Desc: "Compound floating profits into larger positions.", Category: "Futures", Available: false},
		{Key: "futures_dca", Title: "Futures DCA", Desc: "Auto-scale entries and reduce timing risk.", Category: "Futures", Available: true, Params: dcaParams(false)},
		{Key: "arbitrage", Title: "Arbitrage Bot", Desc: "Capture price and funding spread opportunities.", Category: "Futures", Available: false},
		{Key: "rebalancing", Title: "Rebalancing Bot", Desc: "Keep a multi-coin portfolio aligned automatically.", Category: "Spot", Available: false},
		{Key: "spot_dca", Title: "Spot DCA", Desc: "Lower average entry cost with recurring buys.", Category: "Spot", Available: true, Params: dcaParams(true)},
		{Key: "spot_algo", Title: "Spot Algo Orders", Desc: "Split large spot orders into smaller blocks.", Category: "Spot", Available: false},
		{Key: "futures_twap", Title: "Futures TWAP", Desc: "Reduce execution impact with time-sliced orders.", Category: "Futures", Available: true, Params: twapParams()},
		// Available: false in THIS listing only — market_maker is admin-desk-only
		// (see api.go's handleCreate), not offered through the regular user
		// create-bot flow. availableStrategies above stays true because the
		// admin desk path (mm.Service.Create) still calls strategy.Build for
		// it; only this public template card is marked unavailable so the
		// create-bot UI shows it as "Coming soon" instead of clickable.
		{Key: "market_maker", Title: "Market Maker", Desc: "Provide two-sided liquidity anchored to the index price.", Category: "Futures", Available: false, Params: mmParams()},
		// Available: false — options are DISABLED (2026-09-11 product
		// decision: crypto spot/futures only for the current launch, same
		// treatment as forex/commodities/stocks). The strategy itself is
		// untouched below; this is the same "Coming Soon" convention this
		// list already uses for every other not-yet-live entry above
		// (position_snowball, arbitrage, rebalancing, spot_algo, futures_vp).
		{Key: "options_market_maker", Title: "Options Market Maker", Desc: "Quote both sides of an option chain around theoretical fair value.", Category: "Options", Available: false, Params: optionsMMParams()},
		{Key: "futures_vp", Title: "Futures VP", Desc: "Match order size to market urgency levels.", Category: "Futures", Available: false},
	}
}

// ----- shared accounting helpers (avg-cost net-inventory method) -----

// applyBuyFill records a buy fill: base inventory grows, cost basis grows.
func (s *State) applyBuyFill(qty, price decimal.Decimal) {
	held := dec(s.BaseHeld).Add(qty)
	cost := dec(s.QuoteCost).Add(qty.Mul(price))
	s.BaseHeld = held.String()
	s.QuoteCost = cost.String()
	if !held.IsZero() {
		s.AvgEntry = cost.Div(held).String()
	}
}

// applySellFill records a sell fill against avg cost and realizes PnL.
func (s *State) applySellFill(qty, price decimal.Decimal) {
	held := dec(s.BaseHeld)
	avg := decimal.Zero
	if !held.IsZero() {
		avg = dec(s.QuoteCost).Div(held)
	}
	pnl := qty.Mul(price.Sub(avg))
	s.RealizedPnL = dec(s.RealizedPnL).Add(pnl).String()
	newHeld := held.Sub(qty)
	newCost := dec(s.QuoteCost).Sub(qty.Mul(avg))
	if newHeld.IsZero() || newHeld.Sign() != held.Sign() {
		// Flipped through zero: reset cost basis to avoid nonsense avg.
		newCost = decimal.Zero
	}
	if newHeld.IsZero() {
		s.AvgEntry = "0"
	} else {
		s.AvgEntry = newCost.Div(newHeld).String()
	}
	s.BaseHeld = newHeld.String()
	s.QuoteCost = newCost.String()
}

// applyFillDelta accounts the newly-filled portion of a resting order given the
// engine-reported cumulative filled quantity. It applies only (filled -
// alreadyApplied) at the order's limit price, updates the ref's watermark, and
// reports the delta so callers can decide whether a fill actually occurred
// (delta > 0). This is the maker-side counterpart to twap/dca reading
// resp.Filled: it never assumes a vanished order filled in full, so
// self-trade-prevention cancels and restart-orphaned orders account nothing.
func (s *State) applyFillDelta(ref *OrderRef, filled, price decimal.Decimal) decimal.Decimal {
	applied := dec(ref.AppliedFilled)
	delta := filled.Sub(applied)
	if !delta.IsPositive() {
		return decimal.Zero
	}
	if ref.Side == "BUY" {
		s.applyBuyFill(delta, price)
	} else {
		s.applySellFill(delta, price)
	}
	ref.AppliedFilled = filled.String()
	return delta
}

// recordTrade stamps a fill and prunes the 24h trade-time window.
func (s *State) recordTrade(now time.Time) {
	s.MatchedTrades++
	cutoff := now.Add(-24 * time.Hour).UnixMilli()
	kept := s.TradeTimes[:0]
	for _, t := range s.TradeTimes {
		if t >= cutoff {
			kept = append(kept, t)
		}
	}
	s.TradeTimes = append(kept, now.UnixMilli())
}

// Trades24h returns how many fills occurred in the last 24h.
func (s *State) Trades24h(now time.Time) int {
	cutoff := now.Add(-24 * time.Hour).UnixMilli()
	n := 0
	for _, t := range s.TradeTimes {
		if t >= cutoff {
			n++
		}
	}
	return n
}

// pushEquity samples current equity and prunes to the last 7 days.
func (s *State) pushEquity(now time.Time, equity decimal.Decimal) {
	cutoff := now.Add(-7 * 24 * time.Hour).UnixMilli()
	kept := s.Equity[:0]
	for _, p := range s.Equity {
		if p.Ms >= cutoff {
			kept = append(kept, p)
		}
	}
	s.Equity = append(kept, EquityPoint{Ms: now.UnixMilli(), Val: equity.String()})
}

// MaxDrawdown computes the max peak-to-trough drawdown (%) over the equity
// samples, capped to the 7-day window maintained by pushEquity.
func (s *State) MaxDrawdown() decimal.Decimal {
	if len(s.Equity) == 0 {
		return decimal.Zero
	}
	pts := make([]EquityPoint, len(s.Equity))
	copy(pts, s.Equity)
	sort.Slice(pts, func(i, j int) bool { return pts[i].Ms < pts[j].Ms })
	peak := dec(pts[0].Val)
	mdd := decimal.Zero
	for _, p := range pts {
		v := dec(p.Val)
		if v.GreaterThan(peak) {
			peak = v
		}
		if peak.IsPositive() {
			dd := peak.Sub(v).Div(peak).Mul(decimal.NewFromInt(100))
			// A leveraged desk can post equity below zero, which would
			// otherwise make dd exceed 100% against a small early peak
			// (e.g. a $10 peak followed by -$100 equity reads as 1100%
			// drawdown). Drawdown is "how much of the peak was lost," so
			// cap it at 100% — a full loss — rather than showing a
			// nonsensical figure on the admin dashboard.
			if dd.GreaterThan(decimal.NewFromInt(100)) {
				dd = decimal.NewFromInt(100)
			}
			if dd.GreaterThan(mdd) {
				mdd = dd
			}
		}
	}
	return mdd
}
