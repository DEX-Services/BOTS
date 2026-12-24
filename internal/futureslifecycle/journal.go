// Package futureslifecycle is the local durable intent/evidence reducer for
// fresh V2 bots. It is not a native order gateway or authorization provider.
package futureslifecycle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"

	"github.com/dex/bots/internal/models"
)

const StateKey = "nativeFuturesLifecycleV1"
const maxOrders = 128

var ErrConflict = errors.New("Futures lifecycle identity or revision conflict")
var ErrUnknown = errors.New("Futures lifecycle outcome requires native authority reconciliation")

// OrderSpec is the reviewed normal held LIMIT_GTC opening shape, with exact
// positive native raw price/quantity. It is a proposed intent, not a wallet
// reservation, proof, or authorization. No V3 mode is inferred here.
type OrderSpec struct {
	Side     string `json:"side"`
	PriceRaw int64  `json:"priceRaw"`
	QtyRaw   int64  `json:"qtyRaw"`
	Leverage int    `json:"leverage"`
}

type Plan struct {
	BotID        string      `json:"botId"`
	Owner        string      `json:"owner"`
	Symbol       string      `json:"symbol"`
	SpecSHA      string      `json:"specSha"`
	ReleaseRef   string      `json:"releaseRef"`
	ReleaseEpoch int64       `json:"releaseEpoch"`
	Orders       []OrderSpec `json:"orders"`
}

// OpeningObservation mirrors only the currently available matcher opening
// outcome identity fields. This is not independently verified settlement or
// a versioned authoritative owner read.
type OpeningObservation struct {
	ReleaseRef   string `json:"releaseRef"`
	ReleaseEpoch int64  `json:"releaseEpoch"`
	Account      string `json:"account"`
	Symbol       string `json:"symbol"`
	ClientID     string `json:"clientId"`
	OrderID      string `json:"orderId"`
	Status       string `json:"status"`
	QuantityRaw  int64  `json:"quantityRaw"`
	FilledRaw    int64  `json:"filledRaw"`
}

// CancelIntent binds the exact observed order and expected owner version;
// a separately admitted native consent/command is still required.
type CancelIntent struct {
	OrderID         string `json:"orderId"`
	ExpectedVersion int64  `json:"expectedVersion"`
	IntentID        string `json:"intentId"`
	ConsentDigest   string `json:"consentDigest"`
	CommandDigest   string `json:"commandDigest"`
	EffectID        string `json:"effectId"`
}

type CancelRequest struct {
	ExpectedVersion int64
	ConsentDigest   string
	CommandDigest   string
}

// CancelObservation contains only the comparable immutable native receipt
// identity and conservation fields. It contains no credentials, consent
// token or proof that the caller is the native authority.
type CancelObservation struct {
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Account               string `json:"account"`
	Symbol                string `json:"symbol"`
	OrderID               string `json:"orderId"`
	IntentID              string `json:"intentId"`
	ConsentDigest         string `json:"consentDigest"`
	CommandDigest         string `json:"commandDigest"`
	WriterGeneration      int64  `json:"writerGeneration"`
	Version               int64  `json:"version"`
	EffectID              string `json:"effectId"`
	Status                string `json:"status"`
	QtyRaw                int64  `json:"qtyRaw"`
	FilledBeforeRaw       int64  `json:"filledBeforeRaw"`
	FilledAfterRaw        int64  `json:"filledAfterRaw"`
	OpenHoldBeforeRaw     int64  `json:"openHoldBeforeRaw"`
	OpenHoldAfterRaw      int64  `json:"openHoldAfterRaw"`
	ReleasedRaw           int64  `json:"releasedRaw"`
	PositionHoldBeforeRaw int64  `json:"positionHoldBeforeRaw"`
	PositionHoldAfterRaw  int64  `json:"positionHoldAfterRaw"`
	WalletTotalBeforeRaw  int64  `json:"walletTotalBeforeRaw"`
	WalletTotalAfterRaw   int64  `json:"walletTotalAfterRaw"`
}

type Entry struct {
	ClientID          string              `json:"clientId"`
	AttemptRecorded   bool                `json:"attemptRecorded"`
	Opening           *OpeningObservation `json:"opening,omitempty"`
	Cancel            *CancelIntent       `json:"cancel,omitempty"`
	CancelObservation *CancelObservation  `json:"cancelObservation,omitempty"`
}

type Journal struct {
	Plan     Plan    `json:"plan"`
	PlanID   string  `json:"planId"`
	Revision int64   `json:"revision"`
	Entries  []Entry `json:"entries"`
}

func digest(v any) string {
	b, _ := json.Marshal(v) // Only fixed typed inputs and string maps below.
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func identifier(v string) bool {
	if len(v) == 0 || len(v) > 120 {
		return false
	}
	for i, c := range v {
		alnum := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || !strings.ContainsRune("_.:-", c)) {
			return false
		}
	}
	return true
}

func validDigest(v string) bool {
	if len(v) != sha256.Size*2 || v == strings.Repeat("0", sha256.Size*2) || strings.ToLower(v) != v {
		return false
	}
	b, e := hex.DecodeString(v)
	return e == nil && len(b) == sha256.Size
}

// SpecDigest is bound to the exact persisted bot owner and strategy fields.
// It is an idempotency binding only, never authorization.
func SpecDigest(b *models.Bot) string {
	if b == nil {
		return ""
	}
	return digest([]any{"bitdx-futures-bot-spec-v1", b.ID, b.UserID, b.Market, b.Symbol, b.Strategy, b.Investment, b.Config})
}

func validPlan(p Plan) bool {
	if !identifier(p.BotID) || !identifier(p.Owner) || !ordinaryStockSymbol(p.Symbol) || !validDigest(p.SpecSHA) ||
		!identifier(p.ReleaseRef) || p.ReleaseEpoch < 1 || len(p.Orders) == 0 || len(p.Orders) > maxOrders {
		return false
	}
	for _, o := range p.Orders {
		if (o.Side != "BUY" && o.Side != "SELL") || o.PriceRaw <= 0 || o.QtyRaw <= 0 || o.Leverage < 1 || o.Leverage > 100 {
			return false
		}
	}
	return true
}

// Exact ordinary contract roster from matcher ownerModeStockV3. This only
// limits the local proposed plan; actual release/custody/market approval
// remains external. BI2X has its own distinct authority and is not inferred.
func ordinaryStockSymbol(symbol string) bool {
	switch symbol {
	case "ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD":
		return true
	default:
		return false
	}
}

func ownedOrderID(p Plan, client string) string {
	// Matches the existing matcher standardV2OrderID and wallet ownedOrderID.
	return "v2-" + digest([4]string{p.Symbol, p.ReleaseRef, p.Owner, client})
}

func New(b *models.Bot, release string, epoch int64, orders []OrderSpec) (Journal, error) {
	if b == nil || b.Market != models.Futures {
		return Journal{}, ErrConflict
	}
	p := Plan{BotID: b.ID, Owner: b.UserID, Symbol: b.Symbol, SpecSHA: SpecDigest(b), ReleaseRef: release, ReleaseEpoch: epoch, Orders: append([]OrderSpec(nil), orders...)}
	if !validPlan(p) {
		return Journal{}, ErrConflict
	}
	j := Journal{Plan: p, PlanID: digest([]any{"bitdx-futures-bot-plan-v1", p}), Revision: 1, Entries: make([]Entry, len(orders))}
	for i := range j.Entries {
		j.Entries[i].ClientID = digest([]any{"bitdx-futures-bot-client-v1", j.PlanID, i})
	}
	return j, nil
}

func validOpening(p Plan, o OrderSpec, client string, v OpeningObservation) bool {
	if v.ReleaseRef != p.ReleaseRef || v.ReleaseEpoch != p.ReleaseEpoch || v.Account != p.Owner ||
		v.Symbol != p.Symbol || v.ClientID != client || v.OrderID != ownedOrderID(p, client) ||
		v.QuantityRaw != o.QtyRaw || v.FilledRaw < 0 || v.FilledRaw > v.QuantityRaw {
		return false
	}
	switch v.Status {
	case "OPEN":
		return v.FilledRaw == 0
	case "PARTIALLY_FILLED":
		return v.FilledRaw > 0 && v.FilledRaw < v.QuantityRaw
	case "FILLED":
		return v.FilledRaw == v.QuantityRaw
	}
	return false
}

func validCancel(p Plan, e Entry, v CancelObservation) bool {
	c := e.Cancel
	return c != nil && e.Opening != nil && v.ReleaseRef == p.ReleaseRef && v.ReleaseEpoch == p.ReleaseEpoch &&
		v.Account == p.Owner && v.Symbol == p.Symbol && v.OrderID == c.OrderID && v.IntentID == c.IntentID &&
		v.Version == c.ExpectedVersion+1 && v.WriterGeneration > 0 && v.ConsentDigest == c.ConsentDigest &&
		v.CommandDigest == c.CommandDigest && v.EffectID == c.EffectID &&
		v.Status == "applied" && v.QtyRaw == e.Opening.QuantityRaw && v.FilledBeforeRaw >= e.Opening.FilledRaw &&
		v.FilledBeforeRaw < v.QtyRaw && v.FilledBeforeRaw == v.FilledAfterRaw &&
		v.OpenHoldBeforeRaw > 0 && v.OpenHoldAfterRaw == 0 && v.ReleasedRaw == v.OpenHoldBeforeRaw &&
		v.PositionHoldBeforeRaw >= 0 && v.PositionHoldAfterRaw == v.PositionHoldBeforeRaw &&
		v.WalletTotalBeforeRaw == v.WalletTotalAfterRaw && v.WalletTotalBeforeRaw >= v.OpenHoldBeforeRaw &&
		v.WalletTotalBeforeRaw-v.OpenHoldBeforeRaw >= v.PositionHoldBeforeRaw
}

func cancelID(j Journal, i int, order string, version int64) string {
	return digest([]any{"bitdx-futures-bot-cancel-intent-v1", j.PlanID, i, order, version})
}

// This is the existing owned-cancel effect identity formula, not an
// authorization or a command constructor. The native consent and canonical
// command digest still need verification by the independent authority.
func cancelEffect(p Plan, c CancelIntent) string {
	return "cancel-v2-" + digest([]any{"futures-v2-cancel-v1", p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.Owner, c.OrderID, c.ExpectedVersion, c.IntentID, c.ConsentDigest})
}

// Validate checks stored local evidence integrity, not the authenticity of
// its source. A matching digest or conservation shape is never an authority.
func (j Journal) Validate(b *models.Bot) error {
	if b == nil || b.Market != models.Futures || !validPlan(j.Plan) || j.Plan.BotID != b.ID ||
		j.Plan.Owner != b.UserID || j.Plan.Symbol != b.Symbol || j.Plan.SpecSHA != SpecDigest(b) ||
		j.PlanID != digest([]any{"bitdx-futures-bot-plan-v1", j.Plan}) || j.Revision < 1 ||
		j.Revision > 5 || len(j.Entries) != len(j.Plan.Orders) {
		return ErrConflict
	}
	rev := int64(1)
	attempts := 0
	for i, e := range j.Entries {
		if e.ClientID != digest([]any{"bitdx-futures-bot-client-v1", j.PlanID, i}) {
			return ErrConflict
		}
		if e.AttemptRecorded {
			attempts++
			rev++
			if i != 0 {
				return ErrConflict
			} // No next submission until a verified native provider exists.
		}
		if e.Opening != nil {
			rev++
			if !e.AttemptRecorded || !validOpening(j.Plan, j.Plan.Orders[i], e.ClientID, *e.Opening) {
				return ErrConflict
			}
		}
		if e.Cancel != nil {
			rev++
			c := e.Cancel
			if e.Opening == nil || e.Opening.FilledRaw == e.Opening.QuantityRaw || c.OrderID != e.Opening.OrderID ||
				c.ExpectedVersion < 1 || c.ExpectedVersion == math.MaxInt64 || c.IntentID != cancelID(j, i, c.OrderID, c.ExpectedVersion) ||
				!validDigest(c.ConsentDigest) || !validDigest(c.CommandDigest) || c.EffectID != cancelEffect(j.Plan, *c) {
				return ErrConflict
			}
		}
		if e.CancelObservation != nil {
			rev++
			if !validCancel(j.Plan, e, *e.CancelObservation) {
				return ErrConflict
			}
		}
	}
	if attempts > 1 || rev != j.Revision {
		return ErrConflict
	}
	return nil
}

// Change is a closed local evidence operation. There is deliberately no
// running/stopped/authority-granted operation.
type Change struct {
	Index         int
	Attempt       bool
	Opening       *OpeningObservation
	CancelRequest *CancelRequest
	Cancellation  *CancelObservation
}

// Advance returns the exact next journal or a conflict/unknown. No external
// calls are made and no observation may cause further submission or release.
func Advance(b *models.Bot, j Journal, change Change) (Journal, error) {
	if j.Validate(b) != nil || change.Index < 0 || change.Index >= len(j.Entries) {
		return Journal{}, ErrConflict
	}
	n := 0
	if change.Attempt {
		n++
	}
	if change.Opening != nil {
		n++
	}
	if change.CancelRequest != nil {
		n++
	}
	if change.Cancellation != nil {
		n++
	}
	if n != 1 {
		return Journal{}, ErrConflict
	}
	i := change.Index
	e := j.Entries[i]
	next := j
	next.Entries = append([]Entry(nil), j.Entries...)
	switch {
	case change.Attempt:
		if e.AttemptRecorded || i != 0 {
			return Journal{}, ErrUnknown
		}
		e.AttemptRecorded = true
	case change.Opening != nil:
		v := *change.Opening
		if !e.AttemptRecorded || !validOpening(j.Plan, j.Plan.Orders[i], e.ClientID, v) {
			return Journal{}, ErrConflict
		}
		if e.Opening != nil {
			if *e.Opening == v {
				return j, nil
			}
			return Journal{}, ErrConflict
		}
		e.Opening = &v
	case change.CancelRequest != nil:
		r := change.CancelRequest
		if e.Opening == nil || e.Opening.FilledRaw == e.Opening.QuantityRaw || r.ExpectedVersion < 1 || r.ExpectedVersion == math.MaxInt64 ||
			!validDigest(r.ConsentDigest) || !validDigest(r.CommandDigest) {
			return Journal{}, ErrConflict
		}
		c := CancelIntent{OrderID: e.Opening.OrderID, ExpectedVersion: r.ExpectedVersion, IntentID: cancelID(j, i, e.Opening.OrderID, r.ExpectedVersion), ConsentDigest: r.ConsentDigest, CommandDigest: r.CommandDigest}
		c.EffectID = cancelEffect(j.Plan, c)
		if e.Cancel != nil {
			if *e.Cancel == c {
				return j, nil
			}
			return Journal{}, ErrConflict
		}
		e.Cancel = &c
	case change.Cancellation != nil:
		v := *change.Cancellation
		if !validCancel(j.Plan, e, v) {
			return Journal{}, ErrConflict
		}
		if e.CancelObservation != nil {
			if *e.CancelObservation == v {
				return j, nil
			}
			return Journal{}, ErrConflict
		}
		e.CancelObservation = &v
	default:
		return Journal{}, fmt.Errorf("%w: unsupported local change", ErrConflict)
	}
	next.Entries[i] = e
	next.Revision++
	if next.Validate(b) != nil {
		return Journal{}, ErrConflict
	}
	return next, nil
}

func SamePlan(a, b Journal) bool { return a.PlanID == b.PlanID && reflect.DeepEqual(a.Plan, b.Plan) }
