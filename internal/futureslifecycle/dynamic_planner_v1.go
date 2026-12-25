package futureslifecycle

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

// Explicit source/storage bounds, not a configured trading limit or fee.
// History is never evicted to allow another order. A larger durable
// append-only store must be separately reviewed before indefinite cycles.
const maxDynamicCycles = 128
const maxDynamicSlots = 1024
const strategyScaleV1 int64 = 100000000 // committed matcher fixedpoint.Scale

const DynamicStateKeyV1 = "nativeFuturesDynamicStrategyV1"
const StrategyMarketDomainV1 = "BITDX_FUTURES_V3_BOT_STRATEGY_MARKET_V1\n"
const StrategyMarketRoleV1 = "BOT_STRATEGY_MARKET_OBSERVER_V1"

type DynamicStrategyConfigV1 struct {
	Strategy, Side                                            string
	InvestmentRaw, LowerRaw, UpperRaw, AmountRaw, TotalQtyRaw int64
	Grids, Slices                                             int
	IntervalMillis, SliceEveryMillis, Leverage                int64
}

// Exact decimal to the engine's 1e8 atoms: never round a user input up
// or accept unbounded exponent/overflow. Existing config supplies the
// amounts; no new funding, fees, leverage multiplier or margin defaults.
func strategyRawV1(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 40 {
		return 0, false
	}
	p := strings.Split(s, ".")
	if len(p) > 2 || len(p[0]) == 0 {
		return 0, false
	}
	f := ""
	if len(p) == 2 {
		f = p[1]
		if len(f) == 0 || len(f) > 8 {
			return 0, false
		}
	}
	for _, x := range p {
		for _, r := range x {
			if r < '0' || r > '9' {
				return 0, false
			}
		}
	}
	n, ok := new(big.Int).SetString(p[0]+f+strings.Repeat("0", 8-len(f)), 10)
	return func() (int64, bool) {
		if !ok || !n.IsInt64() || n.Sign() <= 0 {
			return 0, false
		}
		return n.Int64(), true
	}()
}
func positiveStrategyIntV1(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 19 {
		return 0, false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, e := strconv.ParseInt(s, 10, 64)
	return n, e == nil && n > 0
}
func DynamicStrategyConfigForV1(b *models.Bot) (DynamicStrategyConfigV1, error) {
	var c DynamicStrategyConfigV1
	if b == nil || b.Market != models.Futures || !ordinaryStockSymbol(b.Symbol) || b.Config == nil || b.Config["marginMode"] != "ISOLATED" {
		return c, ErrConflict
	}
	c.Strategy = b.Strategy
	c.Leverage = 1
	if v := b.Config["leverage"]; v != "" {
		n, ok := positiveStrategyIntV1(v)
		if !ok || n > 100 {
			return c, ErrConflict
		}
		c.Leverage = n
	}
	side := b.Config["side"]
	if side == "" && b.Strategy == "futures_dca" {
		side = "BUY"
	}
	if b.Strategy != "futures_grid" {
		switch side {
		case "BUY":
			c.Side = "LONG"
		case "SELL":
			c.Side = "SHORT"
		default:
			return c, ErrConflict
		}
	}
	switch b.Strategy {
	case "futures_grid":
		var ok bool
		c.InvestmentRaw, ok = strategyRawV1(b.Investment)
		if !ok {
			return c, ErrConflict
		}
		c.LowerRaw, ok = strategyRawV1(b.Config["lowerPrice"])
		if !ok {
			return c, ErrConflict
		}
		c.UpperRaw, ok = strategyRawV1(b.Config["upperPrice"])
		if !ok || c.UpperRaw <= c.LowerRaw {
			return c, ErrConflict
		}
		n, ok := positiveStrategyIntV1(b.Config["grids"])
		if !ok || n < 2 || n >= maxOrders {
			return c, ErrConflict
		}
		c.Grids = int(n)
	case "futures_dca":
		var ok bool
		c.AmountRaw, ok = strategyRawV1(b.Config["amount"])
		if !ok {
			return c, ErrConflict
		}
		n, ok := positiveStrategyIntV1(b.Config["intervalSec"])
		if !ok || n > math.MaxInt64/1000 {
			return c, ErrConflict
		}
		c.IntervalMillis = n * 1000
	case "futures_twap":
		var ok bool
		c.TotalQtyRaw, ok = strategyRawV1(b.Config["totalQty"])
		if !ok {
			return c, ErrConflict
		}
		n, ok := positiveStrategyIntV1(b.Config["slices"])
		if !ok || n > maxDynamicCycles {
			return c, ErrConflict
		}
		c.Slices = int(n)
		d, ok := positiveStrategyIntV1(b.Config["durationSec"])
		if !ok || d > math.MaxInt64/1000 || d*1000/n < 1 {
			return c, ErrConflict
		}
		c.SliceEveryMillis = d * 1000 / n
	default:
		return c, ErrConflict
	}
	return c, nil
}

// New explicit independently admitted strategy observation. This is not
// a deployed market data source or native policy grant. Actual provider
// must supply fresh protected Book/index/config and independently
// approved execution mode and bounds; ordinary price ticker is not
// sufficient. Existing dedicated current checkpoint still required.
type StrategyMarketV1 struct {
	Version                     int    `json:"version"`
	SignerRef                   string `json:"signerRef"`
	IssuerRole                  string `json:"issuerRole"`
	BotID                       string `json:"botId"`
	OwnerID                     string `json:"ownerId"`
	SpecSHA256                  string `json:"specSha256"`
	DynamicID                   string `json:"dynamicId"`
	Symbol                      string `json:"symbol"`
	ReleaseRef                  string `json:"releaseRef"`
	ReleaseEpoch                int64  `json:"releaseEpoch"`
	WorkerID                    string `json:"workerId"`
	WorkerGeneration            int64  `json:"workerGeneration"`
	WorkerLeaseSHA256           string `json:"workerLeaseSha256"`
	WriterID                    string `json:"writerId"`
	WriterGeneration            int64  `json:"writerGeneration"`
	WriterLeaseSHA256           string `json:"writerLeaseSha256"`
	CheckpointRef               string `json:"checkpointRef"`
	SourceSequence              int64  `json:"sourceSequence"`
	BookSequence                int64  `json:"bookSequence"`
	SourceSHA256                string `json:"sourceSha256"`
	BookSHA256                  string `json:"bookSha256"`
	LotRaw                      int64  `json:"lotRaw"`
	TickRaw                     int64  `json:"tickRaw"`
	MaximumQtyRaw               int64  `json:"maximumQtyRaw"`
	MaximumPriceRaw             int64  `json:"maximumPriceRaw"`
	BidRaw                      int64  `json:"bidRaw"`
	AskRaw                      int64  `json:"askRaw"`
	LastRaw                     int64  `json:"lastRaw"`
	BuyWorstRaw                 int64  `json:"buyWorstRaw"`
	SellWorstRaw                int64  `json:"sellWorstRaw"`
	GridPostOnlyApproved        bool   `json:"gridPostOnlyApproved"`
	GridOppositeOpeningApproved bool   `json:"gridOppositeOpeningApproved"`
	MarketIOCApproved           bool   `json:"marketIocApproved"`
	ObservedMillis              int64  `json:"observedMillis"`
	ExpiresMillis               int64  `json:"expiresMillis"`
}
type StrategyMarketInputV1 struct{ Manifest, Signature, Checkpoint, CheckpointSignature []byte }
type StrategyMarketVerifierV1 struct {
	ref string
	key ed25519.PublicKey
}

func NewStrategyMarketVerifierV1(ref, role string, key ed25519.PublicKey) (StrategyMarketVerifierV1, error) {
	if role != StrategyMarketRoleV1 || !identifier(ref) || len(key) != 32 {
		return StrategyMarketVerifierV1{}, ErrConflict
	}
	key = bytes.Clone(key)
	if bytes.Equal(key, make([]byte, 32)) {
		return StrategyMarketVerifierV1{}, ErrConflict
	}
	return StrategyMarketVerifierV1{ref, key}, nil
}

type verifiedStrategyMarketV1 struct {
	m   StrategyMarketV1
	sha string
}

func verifyStrategyMarketV1(j DynamicStrategyJournalV1, r ModeWorkerRunV1, v StrategyMarketVerifierV1, checkpointKey ed25519.PublicKey, in StrategyMarketInputV1, now time.Time) (verifiedStrategyMarketV1, error) {
	var z verifiedStrategyMarketV1
	if len(v.key) != 32 || len(checkpointKey) != 32 || len(in.Manifest) == 0 || len(in.Manifest) > 8192 || len(in.Signature) != 64 || len(in.Checkpoint) == 0 || len(in.Checkpoint) > 8192 || len(in.CheckpointSignature) != 64 {
		return z, ErrConflict
	}
	raw, sig, cp, cps := bytes.Clone(in.Manifest), bytes.Clone(in.Signature), bytes.Clone(in.Checkpoint), bytes.Clone(in.CheckpointSignature)
	var m StrategyMarketV1
	n := now.UnixMilli()
	if !canonicalNativeRequest(raw, 8192, &m) || !ed25519.Verify(v.key, append([]byte(StrategyMarketDomainV1), raw...), sig) ||
		m.Version != 1 || m.SignerRef != v.ref || m.IssuerRole != StrategyMarketRoleV1 || m.BotID != j.BotID || m.OwnerID != j.Owner || m.SpecSHA256 != j.SpecSHA || m.DynamicID != j.ID ||
		m.Symbol != j.Symbol || m.ReleaseRef != j.ReleaseRef || m.ReleaseEpoch != j.ReleaseEpoch || m.WorkerID != r.WorkerID || m.WorkerGeneration != r.Generation || m.WorkerLeaseSHA256 != r.WorkerLeaseSHA256 ||
		m.WriterID != r.WriterID || m.WriterGeneration != r.WriterGeneration || m.WriterLeaseSHA256 != r.WriterLeaseSHA256 ||
		m.LotRaw < 1 || m.TickRaw < 1 || m.MaximumQtyRaw < m.LotRaw || m.MaximumPriceRaw < m.TickRaw || m.BidRaw < 0 || m.AskRaw < 0 || m.LastRaw < 0 ||
		(m.BidRaw > 0 && m.AskRaw > 0 && m.BidRaw > m.AskRaw) || m.ObservedMillis < 1 || m.ObservedMillis > n || m.ExpiresMillis <= n ||
		m.ExpiresMillis <= m.ObservedMillis || r.ClaimExpiresUnix <= now.Unix() {
		return z, ErrConflict
	}
	c, ok := decodeNativeCheckpointV3(cp, cps, checkpointKey, now.Unix())
	if !ok || c.CheckpointRef != m.CheckpointRef || c.ReleaseRef != m.ReleaseRef || c.ReleaseEpoch != m.ReleaseEpoch || c.Symbol != m.Symbol ||
		c.WriterID != m.WriterID || c.WriterGeneration != m.WriterGeneration || c.SourceSequence != m.SourceSequence || c.BookSequence != m.BookSequence ||
		c.SourceSHA256 != m.SourceSHA256 || c.BookSHA256 != m.BookSHA256 || c.ExpiresUnix > math.MaxInt64/1000 ||
		m.ExpiresMillis > c.ExpiresUnix*1000 || r.ClaimExpiresUnix > math.MaxInt64/1000 || m.ExpiresMillis > r.ClaimExpiresUnix*1000 {
		return z, ErrConflict
	}
	return verifiedStrategyMarketV1{m, digest([]any{"bitdx-dynamic-market-v1", shaBytes(raw), shaBytes(sig), shaBytes(cp), shaBytes(cps)})}, nil
}
func strategyMidV1(m StrategyMarketV1, grid bool) (*big.Rat, bool) {
	if m.BidRaw > 0 && m.AskRaw > 0 {
		sum := new(big.Int).Add(big.NewInt(m.BidRaw), big.NewInt(m.AskRaw))
		return new(big.Rat).SetFrac(sum, big.NewInt(2)), true
	}
	if grid && m.LastRaw > 0 {
		return new(big.Rat).SetInt64(m.LastRaw), true
	}
	return nil, false
}
func floorStrategyQtyV1(q *big.Rat, m StrategyMarketV1) (int64, bool) {
	if q == nil || q.Sign() <= 0 || m.LotRaw < 1 {
		return 0, false
	}
	d := new(big.Int).Mul(q.Denom(), big.NewInt(m.LotRaw))
	k := new(big.Int).Quo(q.Num(), d)
	n := k.Mul(k, big.NewInt(m.LotRaw))
	if !n.IsInt64() || n.Sign() <= 0 || n.Int64() > m.MaximumQtyRaw {
		return 0, false
	}
	return n.Int64(), true
}
func quoteStrategyQtyV1(quoteRaw, divisor int64, price *big.Rat, m StrategyMarketV1) (int64, bool) {
	if quoteRaw < 1 || divisor < 1 || price == nil || price.Sign() <= 0 {
		return 0, false
	}
	q := new(big.Rat).SetFrac(new(big.Int).Mul(big.NewInt(quoteRaw), big.NewInt(strategyScaleV1)), big.NewInt(divisor))
	return floorStrategyQtyV1(q.Quo(q, price), m)
}
func gridLevelPriceV1(c DynamicStrategyConfigV1, i int, m StrategyMarketV1) (int64, bool) {
	if i < 0 || i > c.Grids || c.Grids < 2 || !m.GridPostOnlyApproved || m.TickRaw < 1 {
		return 0, false
	}
	// Old grid didn't silently snap price to Tick. Refuse a fractional
	// level or off-tick rather than invent a new product rounding rule.
	step := c.UpperRaw - c.LowerRaw
	if step%int64(c.Grids) != 0 {
		return 0, false
	}
	raw := c.LowerRaw + (step/int64(c.Grids))*int64(i)
	return raw, raw > 0 && raw%m.TickRaw == 0 && raw <= m.MaximumPriceRaw
}
func gridSpecV1(c DynamicStrategyConfigV1, level int, side string, m StrategyMarketV1) (ModeSpecV3, error) {
	var z ModeSpecV3
	px, ok := gridLevelPriceV1(c, level, m)
	if !ok {
		return z, ErrConflict
	}
	if (side == "LONG" && m.AskRaw > 0 && px >= m.AskRaw) || (side == "SHORT" && m.BidRaw > 0 && px <= m.BidRaw) {
		return z, ErrConflict
	}
	qty, ok := quoteStrategyQtyV1(c.InvestmentRaw, int64(c.Grids), new(big.Rat).SetInt64(px), m)
	if !ok {
		return z, ErrConflict
	}
	cap := px
	if side == "SHORT" {
		cap = m.MaximumPriceRaw
	}
	s := ModeSpecV3{Side: side, OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: qty, Leverage: c.Leverage, LimitPriceRaw: px, MaxPriceRaw: cap, PostOnly: true}
	if !s.valid() {
		return z, ErrConflict
	}
	return s, nil
}
func marketSpecV1(c DynamicStrategyConfigV1, m StrategyMarketV1) (ModeSpecV3, error) {
	var z ModeSpecV3
	mid, ok := strategyMidV1(m, false)
	if !ok || !m.MarketIOCApproved {
		return z, ErrConflict
	}
	var qty int64
	if c.Strategy == "futures_dca" {
		qty, ok = quoteStrategyQtyV1(c.AmountRaw, 1, mid, m)
	} else if c.Strategy == "futures_twap" && c.Slices > 0 {
		qty, ok = floorStrategyQtyV1(new(big.Rat).SetFrac64(c.TotalQtyRaw, int64(c.Slices)), m)
	} else {
		return z, ErrConflict
	}
	if !ok {
		return z, ErrConflict
	}
	worst, cap := m.BuyWorstRaw, m.BuyWorstRaw
	if c.Side == "LONG" {
		if worst < m.AskRaw || worst > m.MaximumPriceRaw {
			return z, ErrConflict
		}
	} else if c.Side == "SHORT" {
		worst, cap = m.SellWorstRaw, m.MaximumPriceRaw
		if worst < 1 || worst > m.BidRaw || cap < m.BidRaw {
			return z, ErrConflict
		}
	} else {
		return z, ErrConflict
	}
	if worst%m.TickRaw != 0 || cap%m.TickRaw != 0 {
		return z, ErrConflict
	}
	s := ModeSpecV3{Side: c.Side, OrderType: "MARKET", TimeInForce: "IOC", MarginMode: "ISOLATED", QtyRaw: qty, Leverage: c.Leverage, MarketWorstPriceRaw: worst, MaxPriceRaw: cap}
	if !s.valid() {
		return z, ErrConflict
	}
	return s, nil
}

var ErrDynamicNotDueV1 = errors.New("protected Futures strategy has no independently due candidate")

type DynamicCycleV1 struct {
	Sequence          int           `json:"sequence"`
	Kind              string        `json:"kind"`
	TriggerSHA        string        `json:"triggerSha"`
	ParentOrderID     string        `json:"parentOrderId,omitempty"`
	ParentTerminalSHA string        `json:"parentTerminalSha,omitempty"`
	MarketSHA         string        `json:"marketSha"`
	ObservedMillis    int64         `json:"observedMillis"`
	ExpiresMillis     int64         `json:"expiresMillis"`
	Levels            []int         `json:"levels"`
	Specs             []ModeSpecV3  `json:"specs"`
	Child             ModeJournalV3 `json:"child"`
	FinalSHA          string        `json:"finalSha,omitempty"`
	DecisionMillis    int64         `json:"decisionMillis,omitempty"`
	ActualFilledRaw   int64         `json:"actualFilledRaw,omitempty"`
}
type DynamicStrategyJournalV1 struct {
	Version         int                             `json:"version"`
	ID              string                          `json:"id"`
	BotID           string                          `json:"botId"`
	Owner           string                          `json:"owner"`
	Symbol          string                          `json:"symbol"`
	SpecSHA         string                          `json:"specSha"`
	ReleaseRef      string                          `json:"releaseRef"`
	ReleaseEpoch    int64                           `json:"releaseEpoch"`
	Config          DynamicStrategyConfigV1         `json:"config"`
	AnchorMillis    int64                           `json:"anchorMillis,omitempty"`
	Revision        int64                           `json:"revision"`
	WorkerRuns      []ModeWorkerRunV1               `json:"workerRuns,omitempty"`
	Cycles          []DynamicCycleV1                `json:"cycles"`
	TerminalClosure *DynamicTerminalClosureRecordV1 `json:"terminalClosure,omitempty"`
}

func dynamicIDV1(b *models.Bot, rel string, ep int64) string {
	return digest([]any{"bitdx-futures-bot-dynamic-root-v1", b.ID, b.UserID, b.Symbol, SpecDigest(b), rel, ep})
}
func NewDynamicStrategyJournalV1(b *models.Bot, rel string, ep int64) (DynamicStrategyJournalV1, error) {
	var z DynamicStrategyJournalV1
	c, e := DynamicStrategyConfigForV1(b)
	if e != nil || !identifier(b.ID) || !identifier(b.UserID) || !identifier(rel) || ep < 1 {
		return z, ErrConflict
	}
	return DynamicStrategyJournalV1{Version: 1, ID: dynamicIDV1(b, rel, ep), BotID: b.ID, Owner: b.UserID, Symbol: b.Symbol, SpecSHA: SpecDigest(b), ReleaseRef: rel, ReleaseEpoch: ep, Config: c, Revision: 1, Cycles: []DynamicCycleV1{}}, nil
}
func dynamicWorker(j DynamicStrategyJournalV1) (ModeWorkerRunV1, bool) {
	if len(j.WorkerRuns) == 0 {
		return ModeWorkerRunV1{}, false
	}
	return j.WorkerRuns[len(j.WorkerRuns)-1], true
}
func dynamicStopIntent(j DynamicStrategyJournalV1) bool {
	return workerStopIntentV1(ModeJournalV3{WorkerRuns: j.WorkerRuns})
}
func dynamicIdentityView(j DynamicStrategyJournalV1) ModeJournalV3 {
	// Exact root identity only, not a child or live worker. The independently
	// signed worker permit binds this immutable root ID.
	return ModeJournalV3{Plan: ModePlanV3{Version: 3, BotID: j.BotID, Owner: j.Owner, Symbol: j.Symbol, SpecSHA: j.SpecSHA, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch}, PlanID: j.ID}
}
func cycleBindingV1(root string, c DynamicCycleV1) string {
	return digest([]any{"bitdx-futures-bot-dynamic-cycle-v1", root, c.Sequence, c.Kind, c.TriggerSHA, c.ParentOrderID, c.ParentTerminalSHA, c.MarketSHA, c.ObservedMillis, c.ExpiresMillis, c.Levels, c.Specs})
}
func childForDynamicCycleV1(b *models.Bot, j DynamicStrategyJournalV1, c DynamicCycleV1) (ModeJournalV3, error) {
	child, e := NewModeJournalV3(b, j.ReleaseRef, j.ReleaseEpoch, c.Specs)
	if e != nil {
		return ModeJournalV3{}, e
	}
	child.Plan.DynamicCycleSHA = cycleBindingV1(j.ID, c)
	child.PlanID = modePlanID(child.Plan)
	for i := range child.Entries {
		client := modeClientID(child.PlanID, i)
		child.Entries[i] = ModeEntryV3{ClientID: client, OrderID: w.OwnerModeOrderIDV3(j.Symbol, j.ReleaseRef, j.Owner, client)}
	}
	return child, nil
}
func (j DynamicStrategyJournalV1) Validate(b *models.Bot) error {
	expected, e := NewDynamicStrategyJournalV1(b, j.ReleaseRef, j.ReleaseEpoch)
	if e != nil || j.Version != 1 || j.ID != expected.ID || j.BotID != expected.BotID || j.Owner != expected.Owner || j.Symbol != expected.Symbol || j.SpecSHA != expected.SpecSHA || j.Config != expected.Config ||
		j.Cycles == nil || len(j.Cycles) > maxDynamicCycles || (len(j.Cycles) == 0 && j.AnchorMillis != 0) || (len(j.Cycles) > 0 && j.AnchorMillis != j.Cycles[0].ObservedMillis) {
		return ErrConflict
	}
	wr, ok := validateWorkerRunsV1(j.WorkerRuns)
	if !ok {
		return ErrConflict
	}
	// A positive terminal marker is only compatible with the exact final
	// independent closure record. Dynamic READY remains unsupported.
	for i, r := range j.WorkerRuns {
		if r.ReadySHA256 != "" || (r.TerminalSHA256 != "" && (i != len(j.WorkerRuns)-1 || j.TerminalClosure == nil || !j.TerminalClosure.valid() || j.TerminalClosure.BeforeRevision != j.Revision-1 || r.TerminalSHA256 != closureDigestV1(j.ID, *j.TerminalClosure))) {
			return ErrConflict
		}
	}
	if j.TerminalClosure != nil {
		r, ok := dynamicWorker(j)
		if !ok || r.TerminalSHA256 == "" || r.HeldSHA256 != "" || !validDigest(r.DrainSHA256) || !dynamicStopIntent(j) {
			return ErrConflict
		}
	}
	rev := int64(1) + wr
	slots := 0
	triggers := map[string]bool{}
	orders := map[string]bool{}
	type levelSide struct {
		level int
		side  string
	}
	gridOrders := map[string]levelSide{}
	parents := map[string]bool{}
	nonces, refs := map[string]bool{}, map[string]bool{}
	for i, c := range j.Cycles {
		if c.Sequence != i+1 || !validDigest(c.TriggerSHA) || triggers[c.TriggerSHA] || !validDigest(c.MarketSHA) || c.ObservedMillis < 1 || c.ExpiresMillis <= c.ObservedMillis ||
			len(c.Specs) == 0 || len(c.Specs) > maxOrders || len(c.Levels) != len(c.Specs) || (i > 0 && (j.Cycles[i-1].FinalSHA == "" || c.ObservedMillis < j.Cycles[i-1].ObservedMillis)) {
			return ErrConflict
		}
		triggers[c.TriggerSHA] = true
		switch j.Config.Strategy {
		case "futures_grid":
			if i == 0 {
				if c.Kind != "GRID_INIT" || c.ParentOrderID != "" || c.ParentTerminalSHA != "" || c.TriggerSHA != digest([]any{"grid-initial", j.ID}) {
					return ErrConflict
				}
			} else {
				if c.Kind != "GRID_FLIP" || !orders[c.ParentOrderID] || parents[c.ParentOrderID] || !validDigest(c.ParentTerminalSHA) || len(c.Specs) != 1 ||
					c.TriggerSHA != digest([]any{"grid-terminal-order", j.ID, c.ParentOrderID}) {
					return ErrConflict
				}
				parent := gridOrders[c.ParentOrderID]
				level, side := parent.level-1, "LONG"
				if parent.side == "LONG" {
					level, side = parent.level+1, "SHORT"
				}
				if c.Levels[0] != level || c.Specs[0].Side != side {
					return ErrConflict
				}
				parents[c.ParentOrderID] = true
			}
			for k, s := range c.Specs {
				if !s.PostOnly || s.ReduceOnly || c.Levels[k] < 0 || c.Levels[k] > j.Config.Grids || (i == 0 && k > 0 && c.Levels[k] <= c.Levels[k-1]) {
					return ErrConflict
				}
			}
		case "futures_dca", "futures_twap":
			if (j.Config.Strategy == "futures_dca" && c.Kind != "DCA") || (j.Config.Strategy == "futures_twap" && c.Kind != "TWAP") ||
				c.ParentOrderID != "" || c.ParentTerminalSHA != "" || len(c.Specs) != 1 || c.Levels[0] != -1 || c.Specs[0].OrderType != "MARKET" || c.Specs[0].ReduceOnly {
				return ErrConflict
			}
			if c.Kind == "DCA" {
				if c.TriggerSHA != digest([]any{"dca-interval", j.ID, c.Sequence}) {
					return ErrConflict
				}
				if i > 0 {
					previous := j.Cycles[i-1]
					if previous.DecisionMillis > math.MaxInt64-j.Config.IntervalMillis || c.ObservedMillis < previous.DecisionMillis+j.Config.IntervalMillis {
						return ErrConflict
					}
				}
			} else {
				if c.TriggerSHA != digest([]any{"twap-slice", j.ID, c.Sequence}) {
					return ErrConflict
				}
				if i > 0 {
					if int64(i) > math.MaxInt64/j.Config.SliceEveryMillis {
						return ErrConflict
					}
					offset := int64(i) * j.Config.SliceEveryMillis
					if j.AnchorMillis > math.MaxInt64-offset || c.ObservedMillis < j.AnchorMillis+offset {
						return ErrConflict
					}
				}
			}
		default:
			return ErrConflict
		}
		child, e := childForDynamicCycleV1(b, j, c)
		if e != nil || c.Child.Validate(b) != nil || c.Child.PlanID != child.PlanID || c.Child.Plan.DynamicCycleSHA != child.Plan.DynamicCycleSHA ||
			len(c.Child.WorkerRuns) != 0 || len(c.Child.Entries) != len(c.Specs) {
			return ErrConflict
		}
		slots += len(c.Specs)
		if slots > maxDynamicSlots {
			return ErrConflict
		}
		for k, x := range c.Child.Entries {
			if orders[x.OrderID] {
				return ErrConflict
			}
			orders[x.OrderID] = true
			if j.Config.Strategy == "futures_grid" {
				gridOrders[x.OrderID] = levelSide{c.Levels[k], c.Specs[k].Side}
			}
			for _, h := range []string{x.OpeningGrantNonceSHA, x.CancelGrantNonceSHA} {
				if h != "" {
					if nonces[h] {
						return ErrConflict
					}
					nonces[h] = true
				}
			}
			for _, h := range []string{x.OpeningGrantRefSHA, x.CancelGrantRefSHA} {
				if h != "" {
					if refs[h] {
						return ErrConflict
					}
					refs[h] = true
				}
			}
		}
		rev += c.Child.Revision
		if c.FinalSHA != "" {
			if !validDigest(c.FinalSHA) || c.DecisionMillis < 1 || c.ActualFilledRaw < 0 {
				return ErrConflict
			}
			if (j.Config.Strategy == "futures_grid" && c.ActualFilledRaw != 0) || (j.Config.Strategy != "futures_grid" && c.ActualFilledRaw != c.Specs[0].QtyRaw) {
				return ErrConflict
			}
			for _, x := range c.Child.Entries {
				if x.OpeningRecoverySHA == "" || observedNativeOriginal(x.OpeningDirectSHA, x.OpeningConsumptionSHA) == "" || x.NativeOutcomeSHA == "" {
					return ErrConflict
				}
			}
			rev++
		} else if c.DecisionMillis != 0 || c.ActualFilledRaw != 0 {
			return ErrConflict
		}
	}
	if j.Config.Strategy == "futures_twap" && len(j.Cycles) > j.Config.Slices {
		return ErrConflict
	}
	if j.Revision != rev {
		return ErrConflict
	}
	return nil
}

type DynamicCandidateV1 struct {
	rootID            string
	revision, expires int64
	worker            ModeWorkerRunV1
	cycle             DynamicCycleV1
}
type VerifiedGridTerminalV1 struct {
	rootID            string
	revision          int64
	orderID, proofSHA string
	parentLevel       int
	parentSide        string
	expiresMillis     int64
}

func planDynamicCandidateV1(j DynamicStrategyJournalV1, r ModeWorkerRunV1, m verifiedStrategyMarketV1, terminal VerifiedGridTerminalV1) (DynamicCandidateV1, error) {
	var z DynamicCandidateV1
	if len(j.Cycles) >= maxDynamicCycles || dynamicStopIntent(j) || r.HeldSHA256 != "" || r.ClaimDrain || r.ClaimExpiresUnix < 1 ||
		len(j.Cycles) > 0 && j.Cycles[len(j.Cycles)-1].FinalSHA == "" {
		return z, ErrUnknown
	}
	c := DynamicCycleV1{Sequence: len(j.Cycles) + 1, MarketSHA: m.sha, ObservedMillis: m.m.ObservedMillis, Levels: []int{}, Specs: []ModeSpecV3{}}
	cfg := j.Config
	switch cfg.Strategy {
	case "futures_grid":
		if len(j.Cycles) == 0 {
			c.Kind = "GRID_INIT"
			c.TriggerSHA = digest([]any{"grid-initial", j.ID})
			mid, ok := strategyMidV1(m.m, true)
			if !ok {
				return z, ErrConflict
			}
			for i := 0; i <= cfg.Grids; i++ {
				px, ok := gridLevelPriceV1(cfg, i, m.m)
				if !ok {
					return z, ErrConflict
				}
				cmp := new(big.Rat).SetInt64(px).Cmp(mid)
				if cmp == 0 {
					continue
				}
				side := "SHORT"
				if cmp < 0 {
					side = "LONG"
				}
				spec, e := gridSpecV1(cfg, i, side, m.m)
				if e != nil {
					return z, e
				}
				c.Specs = append(c.Specs, spec)
				c.Levels = append(c.Levels, i)
			}
		} else {
			if terminal.rootID != j.ID || terminal.revision != j.Revision || !validDigest(terminal.proofSHA) || terminal.expiresMillis <= m.m.ObservedMillis {
				return z, ErrDynamicNotDueV1
			}
			if !m.m.GridOppositeOpeningApproved {
				return z, ErrConflict
			}
			c.Kind = "GRID_FLIP"
			c.ParentOrderID = terminal.orderID
			c.ParentTerminalSHA = terminal.proofSHA
			// One child per actual full maker terminal, regardless of repeated
			// signed observations of the same order. No partial or cancel flip.
			c.TriggerSHA = digest([]any{"grid-terminal-order", j.ID, terminal.orderID})
			side, level := "LONG", terminal.parentLevel-1
			if terminal.parentSide == "LONG" {
				side, level = "SHORT", terminal.parentLevel+1
			}
			if level < 0 || level > cfg.Grids {
				return z, ErrDynamicNotDueV1
			}
			spec, e := gridSpecV1(cfg, level, side, m.m)
			if e != nil {
				return z, e
			}
			c.Specs = append(c.Specs, spec)
			c.Levels = append(c.Levels, level)
		}
	case "futures_dca":
		c.Kind = "DCA"
		c.TriggerSHA = digest([]any{"dca-interval", j.ID, c.Sequence})
		if len(j.Cycles) > 0 {
			last := j.Cycles[len(j.Cycles)-1]
			if last.DecisionMillis > math.MaxInt64-cfg.IntervalMillis {
				return z, ErrConflict
			}
			if m.m.ObservedMillis < last.DecisionMillis+cfg.IntervalMillis {
				return z, ErrDynamicNotDueV1
			}
		}
		spec, e := marketSpecV1(cfg, m.m)
		if e != nil {
			return z, e
		}
		c.Specs = append(c.Specs, spec)
		c.Levels = append(c.Levels, -1)
	case "futures_twap":
		if len(j.Cycles) >= cfg.Slices {
			return z, ErrDynamicNotDueV1
		}
		c.Kind = "TWAP"
		c.TriggerSHA = digest([]any{"twap-slice", j.ID, c.Sequence})
		if len(j.Cycles) > 0 {
			if int64(len(j.Cycles)) > math.MaxInt64/cfg.SliceEveryMillis {
				return z, ErrConflict
			}
			offset := int64(len(j.Cycles)) * cfg.SliceEveryMillis
			if j.AnchorMillis > math.MaxInt64-offset {
				return z, ErrConflict
			}
			if m.m.ObservedMillis < j.AnchorMillis+offset {
				return z, ErrDynamicNotDueV1
			}
		}
		spec, e := marketSpecV1(cfg, m.m)
		if e != nil {
			return z, e
		}
		c.Specs = append(c.Specs, spec)
		c.Levels = append(c.Levels, -1)
	default:
		return z, ErrConflict
	}
	if len(c.Specs) == 0 {
		return z, ErrConflict
	}
	total := len(c.Specs)
	for _, old := range j.Cycles {
		if old.TriggerSHA == c.TriggerSHA {
			return z, ErrDynamicNotDueV1
		}
		total += len(old.Specs)
	}
	if total > maxDynamicSlots {
		return z, ErrUnknown
	}
	expiry := m.m.ExpiresMillis
	if c.Kind == "GRID_FLIP" && terminal.expiresMillis < expiry {
		expiry = terminal.expiresMillis
	}
	c.ExpiresMillis = expiry
	return DynamicCandidateV1{j.ID, j.Revision, expiry, r, c}, nil
}
func ApplyDynamicCandidateV1(b *models.Bot, j DynamicStrategyJournalV1, p DynamicCandidateV1, now time.Time) (DynamicStrategyJournalV1, error) {
	if j.Validate(b) != nil || p.rootID != j.ID || p.revision != j.Revision || p.expires <= now.UnixMilli() || p.cycle.ExpiresMillis != p.expires || dynamicStopIntent(j) {
		return DynamicStrategyJournalV1{}, ErrConflict
	}
	r, ok := dynamicWorker(j)
	if !ok || r != p.worker || r.HeldSHA256 != "" || r.ClaimExpiresUnix <= now.Unix() {
		return DynamicStrategyJournalV1{}, ErrConflict
	}
	c := p.cycle
	child, e := childForDynamicCycleV1(b, j, c)
	if e != nil {
		return DynamicStrategyJournalV1{}, e
	}
	c.Child = child
	c.Specs = append([]ModeSpecV3(nil), c.Specs...)
	c.Levels = append([]int(nil), c.Levels...)
	n := j
	n.Cycles = append(append([]DynamicCycleV1(nil), j.Cycles...), c)
	n.Revision++
	if n.AnchorMillis == 0 {
		n.AnchorMillis = c.ObservedMillis
	}
	if n.Validate(b) != nil {
		return DynamicStrategyJournalV1{}, ErrConflict
	}
	return n, nil
}

// Opaque final actual outcome projection, never from requested quantity.
type DynamicCycleFinalV1 struct {
	rootID, planID, sha                                               string
	revision, childRevision, decisionMillis, filledRaw, expiresMillis int64
}

func ApplyDynamicCycleFinalV1(b *models.Bot, j DynamicStrategyJournalV1, p DynamicCycleFinalV1, now time.Time) (DynamicStrategyJournalV1, error) {
	r, ok := dynamicWorker(j)
	if j.Validate(b) != nil || !ok || r.HeldSHA256 != "" || r.ClaimExpiresUnix <= now.Unix() || dynamicStopIntent(j) ||
		p.rootID != j.ID || p.revision != j.Revision || !validDigest(p.sha) || p.expiresMillis <= now.UnixMilli() || len(j.Cycles) == 0 {
		return DynamicStrategyJournalV1{}, ErrConflict
	}
	c := j.Cycles[len(j.Cycles)-1]
	if c.Child.PlanID != p.planID || c.Child.Revision != p.childRevision || p.decisionMillis < 1 || p.filledRaw < 0 || c.FinalSHA != "" {
		return DynamicStrategyJournalV1{}, ErrConflict
	}
	n := j
	n.Cycles = append([]DynamicCycleV1(nil), j.Cycles...)
	c.FinalSHA = p.sha
	c.DecisionMillis = p.decisionMillis
	c.ActualFilledRaw = p.filledRaw
	n.Cycles[len(n.Cycles)-1] = c
	n.Revision++
	if n.Validate(b) != nil {
		return DynamicStrategyJournalV1{}, ErrConflict
	}
	return n, nil
}
