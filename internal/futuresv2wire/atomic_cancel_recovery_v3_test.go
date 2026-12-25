package futuresv2wire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
)

type exitRecoveryFixtureV3 struct {
	plan    []byte
	r       ownerModeRecoveryReadV3
	pin     OwnerModeRecoveryPinV3
	key     ed25519.PrivateKey
	receipt AtomicV3ExitReceipt
}

func newExitRecoveryFixtureV3(t *testing.T, kind string) exitRecoveryFixtureV3 {
	t.Helper()
	h := modeFixtureHashV3("a")
	p := AtomicV3ExitPlan{Version: 3, ActionRef: "exit-fixture-action", EffectID: "exit-fixture-effect", Kind: kind,
		ReleaseRef: "fixture-release", ReleaseEpoch: 3, Symbol: "BTC-BI2XUSD", WriterID: "fixture-writer", WriterGeneration: 4,
		ApprovalRef: "fixture-approval", ApprovalSHA256: h, CheckpointRef: "fixture-pre-checkpoint", SourceSequence: 6, BookSequence: 5, SourceSHA256: h, BookSHA256: h, ObservedUnix: 100, ExpiresUnix: 120,
		First: AtomicV3ExitLeg{OwnerID: "long-owner", OrderID: OwnerModeOrderIDV3("BTC-BI2XUSD", "fixture-release", "long-owner", "long"), LotID: "opening-long:LONG", Side: "LONG", Version: 1,
			QtyRaw: 300000000, RiskRaw: 30000001, FeeRaw: 6000001, EntryNotionalRaw: 300000001, CustodyRef: "long-custody", CustodyVersion: 2, CustodySHA256: h,
			PolicyRef: "policy-long", PolicySHA256: h, InstructionRef: "close-long", LimitRaw: 10000000000},
		Second: &AtomicV3ExitLeg{OwnerID: "short-owner", OrderID: OwnerModeOrderIDV3("BTC-BI2XUSD", "fixture-release", "short-owner", "short"), LotID: "opening-short:SHORT", Side: "SHORT", Version: 1,
			QtyRaw: 300000000, RiskRaw: 30000001, FeeRaw: 6000001, EntryNotionalRaw: 300000001, CustodyRef: "short-custody", CustodyVersion: 2, CustodySHA256: h,
			PolicyRef: "policy-short", PolicySHA256: h, InstructionRef: "close-short", LimitRaw: 10000000000},
		Clearing: &AtomicV3ExitClearing{OwnerID: "pool-owner", CustodyRef: "pool-custody", Version: 1, CustodySHA256: h, FundedRaw: 50000000, PrincipalRaw: 50000000},
		PriceRaw: 10000000000, MakerSide: "LONG", TradeID: "close-fixture-trade", MatchEvidenceRef: "fixture-match", MatchEvidenceSHA256: h}
	if kind == "CANCEL" {
		p.Second = nil
		p.Clearing = nil
		p.PriceRaw = 0
		p.MakerSide = ""
		p.TradeID = ""
		p.MatchEvidenceRef = ""
		p.MatchEvidenceSHA256 = ""
		p.First.LotID = ""
		p.First.EntryNotionalRaw = 0
		p.First.InstructionRef = ""
		p.First.LimitRaw = 0
	}
	// Genuine surviving resting projection. A cancelled remainder is not
	// shown; a separate unchanged resting order stays visible.
	survivor := OwnerModeRecoveryBookRowV3{ID: OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, "unrelated-owner", "rest"), Account: "unrelated-owner", ClientID: "rest", Side: "SHORT",
		PriceRaw: 101, MaxPriceRaw: 101, QtyRaw: 2, RemainingRaw: 2, Leverage: 10, HeldRaw: json.Number("1"), HeldRiskRaw: 1, CreatedNS: 123, Version: 1,
		PolicyRef: "unrelated-policy", PolicySHA256: h, CustodyRef: "unrelated-custody", CustodyVersion: 1, CustodySHA256: h}
	seq := p.BookSequence
	if kind == "CANCEL" {
		seq++
	}
	b := recoveryJSONV3(t, ownerModeRecoveryBookImageV3{3, p.ReleaseRef, p.ReleaseEpoch, p.Symbol, seq, recoveryRowsV3(t, survivor)})
	bSHA := ownerModeDigestV3(b)
	if kind != "CANCEL" {
		p.BookSHA256 = bSHA
	}
	plan, e := EncodeAtomicV3CancelPlan(p)
	if e != nil {
		t.Fatal(e)
	}
	planSHA := ownerModeDigestV3(plan)
	receipt := AtomicV3ExitReceipt{Version: 3, Kind: p.Kind, ActionRef: p.ActionRef, EffectID: p.EffectID, PlanSHA256: planSHA, Status: "COMMITTED", WriterGeneration: p.WriterGeneration, DecisionUnix: p.ObservedUnix, QtyRaw: p.First.QtyRaw}
	custody := recoveryRowsV3(t, ownerModeRecoveryCustodyV3{survivor.Account, survivor.CustodyRef, survivor.CustodyVersion, survivor.CustodySHA256},
		ownerModeRecoveryCustodyV3{p.First.OwnerID, p.First.CustodyRef, p.First.CustodyVersion + 1, modeFixtureHashV3("b")})
	positions := []json.RawMessage{}
	if kind == "CANCEL" {
		receipt.CanceledOrderID = p.First.OrderID
		receipt.CanceledVersion = p.First.Version + 1
		receipt.CancelHeldReleased = p.First.RiskRaw + p.First.FeeRaw
		// A prior opening lot from that order is unaffected by cancelling
		// its still-resting remainder.
		positions = recoveryRowsV3(t, ownerModeRecoveryLotV3{"old-trade:LONG", p.First.OwnerID, "LONG", 1, 100, json.Number("1"), 1, 0, 1, p.First.OrderID})
	}

	receiptRaw := recoveryJSONV3(t, receipt)
	if _, e = DecodeAtomicV3CancelReceipt(receiptRaw, plan, p); e != nil {
		t.Fatal("fixture exact exit receipt", e)
	}
	receiptSHA := ownerModeDigestV3(receiptRaw)
	source := recoveryJSONV3(t, ownerModeRecoverySourceImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol,
		WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: p.SourceSequence + 1, BookSequence: seq, BookSHA256: bSHA, Custody: custody, Positions: positions,
		Effects: recoveryRowsV3(t, ownerModeRecoveryEffectV3{p.EffectID, planSHA, receiptSHA}), Outcomes: recoveryRowsV3(t, ownerModeRecoveryOutcomeV3{planSHA, receiptSHA}),
		Outbox: recoveryRowsV3(t, ownerModeRecoveryEventV3{planSHA, h})})
	sourceSHA := ownerModeDigestV3(source)
	r := ownerModeRecoveryReadV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration,
		PlanSHA256: planSHA, OutcomeSHA256: receiptSHA, OutcomeBytes: base64.StdEncoding.EncodeToString(receiptRaw),
		PreSourceSequence: p.SourceSequence, PreBookSequence: p.BookSequence, PreSourceSHA256: p.SourceSHA256, PreBookSHA256: p.BookSHA256,
		PostSourceSequence: p.SourceSequence + 1, PostBookSequence: seq, PostSourceSHA256: sourceSHA, PostBookSHA256: bSHA,
		PostSourceBytes: base64.StdEncoding.EncodeToString(source), PostBookBytes: base64.StdEncoding.EncodeToString(b),
		CurrentSourceSequence: p.SourceSequence + 1, CurrentBookSequence: seq, CurrentSourceSHA256: sourceSHA, CurrentBookSHA256: bSHA}
	seed := sha256.Sum256([]byte("synthetic exit signed recovery fixture only"))
	key := ed25519.NewKeyFromSeed(seed[:])
	pin := OwnerModeRecoveryPinV3{ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, CurrentCheckpointRef: "fixture-post-checkpoint",
		LeaseSHA256: h, RecoverySignerRef: "synthetic-exit-recovery", CheckpointSignerRef: "synthetic-pre-checkpoint", CheckpointSignerSHA256: h, RecoverySigner: key.Public().(ed25519.PublicKey), ExpiresUnix: 140}
	return exitRecoveryFixtureV3{plan, r, pin, key, receipt}
}
func (f exitRecoveryFixtureV3) sealed(t *testing.T) (OwnerModeRecoveryPinV3, []byte, []byte, []byte) {
	t.Helper()
	r := f.r
	pin := f.pin
	pin.CurrentSourceSequence, pin.CurrentBookSequence = r.CurrentSourceSequence, r.CurrentBookSequence
	pin.CurrentSourceSHA256, pin.CurrentBookSHA256 = r.CurrentSourceSHA256, r.CurrentBookSHA256
	reader := recoveryJSONV3(t, r)
	p, e := DecodeAtomicV3CancelPlan(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	m := AtomicV3ExitRecoveryManifest{Version: 3, SignerRef: pin.RecoverySignerRef, ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration,
		CurrentCheckpointRef: pin.CurrentCheckpointRef, ActionRef: p.ActionRef, EffectID: p.EffectID, Kind: p.Kind, PlanSHA256: r.PlanSHA256, OutcomeSHA256: r.OutcomeSHA256, ReaderSHA256: ownerModeDigestV3(reader),
		PreSourceSequence: r.PreSourceSequence, PreBookSequence: r.PreBookSequence, PreSourceSHA256: r.PreSourceSHA256, PreBookSHA256: r.PreBookSHA256,
		PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostSourceSHA256: r.PostSourceSHA256, PostBookSHA256: r.PostBookSHA256,
		CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256,
		ObservedUnix: 110, ExpiresUnix: 130}
	raw := recoveryJSONV3(t, m)
	return pin, reader, raw, ed25519.Sign(f.key, append([]byte(AtomicV3ExitRecoveryDomain), raw...))
}
func (f exitRecoveryFixtureV3) verify(t *testing.T) (AtomicV3VerifiedExitRecovery, error) {
	t.Helper()
	pin, reader, m, sig := f.sealed(t)
	return VerifyAtomicV3ExitRecovery(pin, f.plan, reader, m, sig, 115)
}
func TestAtomicV3SignedCancelRecoveryCurrentAndOriginal(t *testing.T) {
	f := newExitRecoveryFixtureV3(t, "CANCEL")
	v, e := f.verify(t)
	if e != nil {
		t.Fatal(e)
	}
	original, ok := v.OriginalReceipt()
	if !ok || !bytes.Equal(original, mustDecodeRecoveryFixtureV3(f.r.OutcomeBytes)) {
		t.Fatal("original receipt changed")
	}
	_, book, ok := v.CurrentBook()
	if !ok || len(book) != 1 || book[0].Account != "unrelated-owner" {
		t.Fatal("current surviving order missing")
	}
	f.r.CurrentSourceSequence++
	f.r.CurrentSourceSHA256 = modeFixtureHashV3("e")
	v, e = f.verify(t)
	if e != nil {
		t.Fatal("historical original", e)
	}
	if _, ok = v.OriginalReceipt(); !ok {
		t.Fatal("historical original lost")
	}
	if _, _, ok = v.CurrentBook(); ok {
		t.Fatal("stale image accepted")
	}
}
func TestAtomicV3SignedCancelRecoveryRejectsScopeAndMissingEffect(t *testing.T) {
	f := newExitRecoveryFixtureV3(t, "CANCEL")
	pin, raw, m, sig := f.sealed(t)
	pin.CurrentBookSHA256 = modeFixtureHashV3("e")
	if _, e := VerifyAtomicV3ExitRecovery(pin, f.plan, raw, m, sig, 115); e == nil {
		t.Fatal("wrong independently pinned head")
	}
	var s ownerModeRecoverySourceImageV3
	if e := json.Unmarshal(mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes), &s); e != nil {
		t.Fatal(e)
	}
	s.Effects = []json.RawMessage{}
	raw = recoveryJSONV3(t, s)
	f.r.PostSourceBytes = base64.StdEncoding.EncodeToString(raw)
	f.r.PostSourceSHA256 = ownerModeDigestV3(raw)
	f.r.CurrentSourceSHA256 = f.r.PostSourceSHA256
	if _, e := f.verify(t); e == nil {
		t.Fatal("missing effect accepted")
	}
}
