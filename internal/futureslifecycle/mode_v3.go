package futureslifecycle

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

func shaBytes(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

const ModeV3StateKey = "nativeFuturesModeLifecycleV3"

// ModeSpecV3 is the immutable proposed per-order economic request. It contains
// no policy approval, custody authority, writer lease or actual receipt.
// Only the digest of this typed request is kept in the bot's JSON state.
type ModeSpecV3 struct {
	Side                string `json:"side"`
	OrderType           string `json:"orderType"`
	TimeInForce         string `json:"timeInForce"`
	MarginMode          string `json:"marginMode"`
	QtyRaw              int64  `json:"qtyRaw"`
	Leverage            int64  `json:"leverage"`
	LimitPriceRaw       int64  `json:"limitPriceRaw"`
	MarketWorstPriceRaw int64  `json:"marketWorstPriceRaw"`
	MaxPriceRaw         int64  `json:"maxPriceRaw"`
	PostOnly            bool   `json:"postOnly"`
	ReduceOnly          bool   `json:"reduceOnly"`
	LotID               string `json:"lotId"`
	LotVersion          int64  `json:"lotVersion"`
	LotSide             string `json:"lotSide"`
	LotQtyRaw           int64  `json:"lotQtyRaw"`
}

func (s ModeSpecV3) valid() bool {
	if (s.Side != "LONG" && s.Side != "SHORT") || s.MarginMode != "ISOLATED" ||
		s.QtyRaw < 1 || s.Leverage < 1 || s.Leverage > 100 || s.MaxPriceRaw < 1 {
		return false
	}
	switch s.OrderType {
	case "LIMIT":
		if s.LimitPriceRaw < 1 || s.MarketWorstPriceRaw != 0 || s.MaxPriceRaw < s.LimitPriceRaw ||
			(s.Side == "LONG" && s.MaxPriceRaw != s.LimitPriceRaw) {
			return false
		}
	case "MARKET":
		if s.TimeInForce != "IOC" || s.PostOnly || s.LimitPriceRaw != 0 || s.MarketWorstPriceRaw < 1 ||
			s.MaxPriceRaw < s.MarketWorstPriceRaw || (s.Side == "LONG" && s.MaxPriceRaw != s.MarketWorstPriceRaw) {
			return false
		}
	default:
		return false
	}
	if s.PostOnly {
		if s.OrderType != "LIMIT" || s.TimeInForce != "GTC" || s.ReduceOnly {
			return false
		}
	} else if s.TimeInForce != "IOC" && s.TimeInForce != "FOK" {
		return false
	}
	if s.ReduceOnly {
		return identifier(s.LotID) && s.LotVersion >= 1 && (s.LotSide == "LONG" || s.LotSide == "SHORT") &&
			s.LotSide != s.Side && s.LotQtyRaw >= s.QtyRaw
	}
	return s.LotID == "" && s.LotVersion == 0 && s.LotSide == "" && s.LotQtyRaw == 0
}

func modeIntentSpec(i futuresv2wire.OwnerModeIntentV3) ModeSpecV3 {
	return ModeSpecV3{
		Side: i.Side, OrderType: i.OrderType, TimeInForce: i.TimeInForce, MarginMode: i.MarginMode,
		QtyRaw: i.QtyRaw, Leverage: i.Leverage, LimitPriceRaw: i.LimitPriceRaw, MarketWorstPriceRaw: i.MarketWorstPriceRaw,
		MaxPriceRaw: i.MaxPriceRaw, PostOnly: i.PostOnly, ReduceOnly: i.ReduceOnly,
		LotID: i.LotID, LotVersion: i.LotVersion, LotSide: i.LotSide, LotQtyRaw: i.LotQtyRaw,
	}
}

func modeSpecDigest(s ModeSpecV3) string {
	return digest([]any{"bitdx-futures-bot-mode-request-v3", s})
}

type ModePlanV3 struct {
	Version      int      `json:"version"`
	BotID        string   `json:"botId"`
	Owner        string   `json:"owner"`
	Symbol       string   `json:"symbol"`
	SpecSHA      string   `json:"specSha"`
	ReleaseRef   string   `json:"releaseRef"`
	ReleaseEpoch int64    `json:"releaseEpoch"`
	RequestSHA   []string `json:"requestSha"`
	// Optional deterministic binding for a distinct append-only strategy
	// cycle. Fixed initial-plan identities remain byte-identical.
	DynamicCycleSHA string `json:"dynamicCycleSha,omitempty"`
}

type ModeEntryV3 struct {
	ClientID string `json:"clientId"`
	OrderID  string `json:"orderId"`
	// Shape-only SHA values are local correlation evidence. Bot state is
	// projected by existing API routes: never store raw private plan,
	// receipt, custody, lot, grant, signer or wallet fields in this journal.
	IntentSHA             string `json:"intentSha,omitempty"`
	NativePlanSHA         string `json:"nativePlanSha,omitempty"`
	NativeOutcomeSHA      string `json:"nativeOutcomeSha,omitempty"`
	OpeningGrantSHA       string `json:"openingGrantSha,omitempty"`
	OpeningGrantNonceSHA  string `json:"openingGrantNonceSha,omitempty"`
	OpeningGrantRefSHA    string `json:"openingGrantRefSha,omitempty"`
	CancelGrantSHA        string `json:"cancelGrantSha,omitempty"`
	CancelGrantNonceSHA   string `json:"cancelGrantNonceSha,omitempty"`
	CancelGrantRefSHA     string `json:"cancelGrantRefSha,omitempty"`
	NativeExitPlanSHA     string `json:"nativeExitPlanSha,omitempty"`
	NativeExitReceiptSHA  string `json:"nativeExitReceiptSha,omitempty"`
	OpeningDispatchSHA    string `json:"openingDispatchSha,omitempty"`
	OpeningDirectSHA      string `json:"openingDirectSha,omitempty"`
	OpeningConsumptionSHA string `json:"openingConsumptionSha,omitempty"`
	OpeningRecoverySHA    string `json:"openingRecoverySha,omitempty"`
	CancelDispatchSHA     string `json:"cancelDispatchSha,omitempty"`
	CancelDirectSHA       string `json:"cancelDirectSha,omitempty"`
	CancelConsumptionSHA  string `json:"cancelConsumptionSha,omitempty"`
	CancelRecoverySHA     string `json:"cancelRecoverySha,omitempty"`
}

type ModeJournalV3 struct {
	Plan       ModePlanV3        `json:"plan"`
	PlanID     string            `json:"planId"`
	Revision   int64             `json:"revision"`
	Entries    []ModeEntryV3     `json:"entries"`
	WorkerRuns []ModeWorkerRunV1 `json:"workerRuns,omitempty"`
}

func modePlanID(p ModePlanV3) string {
	return digest([]any{"bitdx-futures-bot-mode-plan-v3", p})
}

func modeClientID(plan string, index int) string {
	return digest([]any{"bitdx-futures-bot-mode-client-v3", plan, index})
}

// The ordinary existing held GTC journal has a different domain/StateKey:
// do not silently reinterpret its client IDs or its economic plan as V3.
func NewModeJournalV3(b *models.Bot, release string, epoch int64, specs []ModeSpecV3) (ModeJournalV3, error) {
	if b == nil || b.Market != models.Futures || !identifier(b.ID) || !identifier(b.UserID) ||
		!ordinaryStockSymbol(b.Symbol) || !identifier(release) || epoch < 1 || len(specs) == 0 || len(specs) > maxOrders {
		return ModeJournalV3{}, ErrConflict
	}
	p := ModePlanV3{Version: 3, BotID: b.ID, Owner: b.UserID, Symbol: b.Symbol, SpecSHA: SpecDigest(b), ReleaseRef: release, ReleaseEpoch: epoch, RequestSHA: make([]string, len(specs))}
	for i, s := range specs {
		if !s.valid() {
			return ModeJournalV3{}, ErrConflict
		}
		p.RequestSHA[i] = modeSpecDigest(s)
	}
	j := ModeJournalV3{Plan: p, PlanID: modePlanID(p), Revision: 1, Entries: make([]ModeEntryV3, len(specs))}
	for i := range j.Entries {
		c := modeClientID(j.PlanID, i)
		j.Entries[i] = ModeEntryV3{ClientID: c, OrderID: futuresv2wire.OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, p.Owner, c)}
	}
	return j, nil
}

// Validate proves only local immutable journal identity and revision.
// Persisted hash strings are not standalone evidence of a verified native
// plan, current recovery head, role, authority or actual commitment.
func (j ModeJournalV3) Validate(b *models.Bot) error {
	p := j.Plan
	if b == nil || b.Market != models.Futures || p.Version != 3 || p.BotID != b.ID || p.Owner != b.UserID || p.Symbol != b.Symbol ||
		!identifier(p.BotID) || !identifier(p.Owner) || !ordinaryStockSymbol(p.Symbol) || !identifier(p.ReleaseRef) ||
		p.ReleaseEpoch < 1 || p.SpecSHA != SpecDigest(b) || !validDigest(p.SpecSHA) || j.PlanID != modePlanID(p) ||
		(p.DynamicCycleSHA != "" && !validDigest(p.DynamicCycleSHA)) ||
		len(p.RequestSHA) == 0 || len(p.RequestSHA) > maxOrders || len(j.Entries) != len(p.RequestSHA) {
		return ErrConflict
	}
	rev := int64(1)
	nonces, grants := map[string]bool{}, map[string]bool{}
	for n, e := range j.Entries {
		if !validDigest(p.RequestSHA[n]) || e.ClientID != modeClientID(j.PlanID, n) ||
			e.OrderID != futuresv2wire.OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, p.Owner, e.ClientID) {
			return ErrConflict
		}
		if e.NativePlanSHA != "" {
			if !validDigest(e.NativePlanSHA) || !validDigest(e.IntentSHA) {
				return ErrConflict
			}
			rev++
		} else if e.IntentSHA != "" {
			return ErrConflict
		}
		if e.NativeOutcomeSHA != "" {
			if e.NativePlanSHA == "" || !validDigest(e.NativeOutcomeSHA) {
				return ErrConflict
			}
			rev++
		}
		if e.OpeningGrantSHA != "" {
			if e.NativePlanSHA == "" || !validDigest(e.OpeningGrantSHA) || !validDigest(e.OpeningGrantNonceSHA) ||
				!validDigest(e.OpeningGrantRefSHA) || nonces[e.OpeningGrantNonceSHA] || grants[e.OpeningGrantRefSHA] {
				return ErrConflict
			}
			nonces[e.OpeningGrantNonceSHA], grants[e.OpeningGrantRefSHA] = true, true
			rev++
		} else if e.OpeningGrantNonceSHA != "" || e.OpeningGrantRefSHA != "" {
			return ErrConflict
		}
		if e.CancelGrantSHA != "" {
			if e.OpeningGrantSHA == "" || e.NativeOutcomeSHA == "" || !validDigest(e.CancelGrantSHA) ||
				!validDigest(e.CancelGrantNonceSHA) || !validDigest(e.CancelGrantRefSHA) || !validDigest(e.NativeExitPlanSHA) ||
				nonces[e.CancelGrantNonceSHA] || grants[e.CancelGrantRefSHA] {
				return ErrConflict
			}
			nonces[e.CancelGrantNonceSHA], grants[e.CancelGrantRefSHA] = true, true
			rev++
		} else if e.CancelGrantNonceSHA != "" || e.CancelGrantRefSHA != "" || e.NativeExitPlanSHA != "" {
			return ErrConflict
		}
		if e.NativeExitReceiptSHA != "" {
			if e.CancelGrantSHA == "" || !validDigest(e.NativeExitReceiptSHA) {
				return ErrConflict
			}
			rev++
		}
		for _, proof := range [][2]string{
			{e.OpeningDispatchSHA, e.OpeningGrantSHA},
			{e.OpeningDirectSHA, e.OpeningDispatchSHA},
			{e.OpeningConsumptionSHA, e.OpeningDispatchSHA},
			{e.OpeningRecoverySHA, observedNativeOriginal(e.OpeningDirectSHA, e.OpeningConsumptionSHA)},
			{e.CancelDispatchSHA, e.CancelGrantSHA},
			{e.CancelDirectSHA, e.CancelDispatchSHA},
			{e.CancelConsumptionSHA, e.CancelDispatchSHA},
			{e.CancelRecoverySHA, observedNativeOriginal(e.CancelDirectSHA, e.CancelConsumptionSHA)},
		} {
			if proof[0] != "" {
				if !validDigest(proof[0]) || !validDigest(proof[1]) {
					return ErrConflict
				}
				rev++
			}
		}
		if (e.OpeningDirectSHA != "" && e.OpeningDirectSHA != e.NativeOutcomeSHA) ||
			(e.CancelDirectSHA != "" && e.CancelDirectSHA != e.NativeExitReceiptSHA) ||
			(e.OpeningConsumptionSHA != "" && !validDigest(e.NativeOutcomeSHA)) ||
			(e.CancelConsumptionSHA != "" && !validDigest(e.NativeExitReceiptSHA)) ||
			(e.CancelDispatchSHA != "" && e.OpeningRecoverySHA == "") {
			return ErrConflict
		}
	}
	workerRev, ok := validateWorkerRunsV1(j.WorkerRuns)
	if !ok || rev+workerRev != j.Revision {
		return ErrConflict
	}
	return nil
}

// ModeEvidenceV3 owns bounded copies of the original candidate wire bytes.
// The slices are private so a caller cannot mutate a snapshot during a
// store transaction or after the decoder has accepted it.
type ModeEvidenceV3 struct {
	plan, outcome []byte
}

// SnapshotModeEvidenceV3 bounds input before allocating and copies it before
// any database lock wait. The caps match the pinned shared V3 codec.
func SnapshotModeEvidenceV3(plan, outcome []byte) (ModeEvidenceV3, error) {
	if len(plan) == 0 || len(plan) > 128<<10 || len(outcome) > 512<<10 {
		return ModeEvidenceV3{}, ErrConflict
	}
	return ModeEvidenceV3{
		plan: append([]byte(nil), plan...), outcome: append([]byte(nil), outcome...),
	}, nil
}

// ObserveModeV3 validates the exact canonical wire defined by backend and
// matcher (including original receipt bytes and all V3 shape/conservation
// checks) against this immutable proposed request. This is a local evidence
// operation only. No send, current role/assertion verification, start,
// stop, further submission or cleanup is authorized by shape observations.
// Any actual authority proof must arrive through the separately approved
// bot-specific native producer, which does not yet exist.
func ObserveModeV3(b *models.Bot, j ModeJournalV3, index int, planBytes, outcomeBytes []byte) (ModeJournalV3, error) {
	snapshot, err := SnapshotModeEvidenceV3(planBytes, outcomeBytes)
	if err != nil {
		return ModeJournalV3{}, err
	}
	return ObserveModeV3Snapshot(b, j, index, snapshot)
}

// ObserveModeV3Snapshot validates and hashes the same immutable byte snapshot.
func ObserveModeV3Snapshot(b *models.Bot, j ModeJournalV3, index int, evidence ModeEvidenceV3) (ModeJournalV3, error) {
	if j.Validate(b) != nil || index < 0 || index >= len(j.Entries) {
		return ModeJournalV3{}, ErrConflict
	}
	p, err := futuresv2wire.DecodeOwnerModePlanV3(evidence.plan)
	if err != nil {
		return ModeJournalV3{}, ErrConflict
	}
	i := p.Intent
	e := j.Entries[index]
	local := j.Plan
	if i.Symbol != local.Symbol || i.ReleaseRef != local.ReleaseRef || i.ReleaseEpoch != local.ReleaseEpoch ||
		i.OwnerID != local.Owner || i.ClientID != e.ClientID || i.OrderID != e.OrderID ||
		modeSpecDigest(modeIntentSpec(i)) != local.RequestSHA[index] {
		return ModeJournalV3{}, ErrConflict
	}
	planSHA, err := futuresv2wire.OwnerModePlanDigestV3(p)
	if err != nil {
		return ModeJournalV3{}, ErrConflict
	}
	if e.NativePlanSHA != "" && (e.NativePlanSHA != planSHA || e.IntentSHA != p.IntentSHA256) {
		return ModeJournalV3{}, ErrConflict
	}
	next := j
	next.Entries = append([]ModeEntryV3(nil), j.Entries...)
	if e.NativePlanSHA == "" {
		e.NativePlanSHA, e.IntentSHA = planSHA, p.IntentSHA256
		next.Revision++
	}
	if len(evidence.outcome) > 0 {
		_, err := futuresv2wire.DecodeOwnerModeOutcomeV3(evidence.outcome, p)
		if err != nil {
			return ModeJournalV3{}, ErrConflict
		}
		// Decoder requires exact canonical original bytes. Hash those bytes,
		// not a reconstructed receipt or application-specific projection.
		h := shaBytes(evidence.outcome)
		if e.NativeOutcomeSHA != "" && e.NativeOutcomeSHA != h {
			return ModeJournalV3{}, ErrConflict
		}
		if e.NativeOutcomeSHA == "" {
			e.NativeOutcomeSHA = h
			next.Revision++
		}
	}
	next.Entries[index] = e
	if next.Validate(b) != nil {
		return ModeJournalV3{}, ErrConflict
	}
	return next, nil
}
