package futureslifecycle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"reflect"
	"sync"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

const WorkerPermitDomainV1 = "BITDX_FUTURES_V3_BOT_WORKER_LEASE_V1\n"
const WorkerPermitRoleV1 = "BOT_STRATEGY_WORKER_AUTHORITY_V1"

// Additional independently admitted worker fence and bounded lease, not an
// opening/cancel grant, signer, owner consent or native writer credential.
// Claim requires the real external authority to fence earlier workers; a
// local process ID, lost ACK or empty state is never that proof.
type WorkerPermitV1 struct {
	Version               int    `json:"version"`
	Phase                 string `json:"phase"`
	IssuerRole            string `json:"issuerRole"`
	SignerRef             string `json:"signerRef"`
	PermitRef             string `json:"permitRef"`
	BotID                 string `json:"botId"`
	OwnerID               string `json:"ownerId"`
	SpecSHA256            string `json:"specSha256"`
	BotPlanID             string `json:"botPlanId"`
	Symbol                string `json:"symbol"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	WorkerID              string `json:"workerId"`
	WorkerGeneration      int64  `json:"workerGeneration"`
	FencedThrough         int64  `json:"fencedThrough"`
	WorkerLeaseSHA256     string `json:"workerLeaseSha256"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	WriterLeaseSHA256     string `json:"writerLeaseSha256"`
	CurrentCheckpointRef  string `json:"currentCheckpointRef"`
	CurrentSourceSequence int64  `json:"currentSourceSequence"`
	CurrentBookSequence   int64  `json:"currentBookSequence"`
	CurrentSourceSHA256   string `json:"currentSourceSha256"`
	CurrentBookSHA256     string `json:"currentBookSha256"`
	EvidenceSHA256        string `json:"evidenceSha256"`
	IssuedUnix            int64  `json:"issuedUnix"`
	ExpiresUnix           int64  `json:"expiresUnix"`
}

type WorkerPermitVerifierV1 struct {
	signerRef string
	key       ed25519.PublicKey
}

func NewWorkerPermitVerifierV1(ref, role string, key ed25519.PublicKey) (WorkerPermitVerifierV1, error) {
	if role != WorkerPermitRoleV1 || !identifier(ref) || len(key) != ed25519.PublicKeySize {
		return WorkerPermitVerifierV1{}, ErrConflict
	}
	key = bytes.Clone(key)
	if bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
		return WorkerPermitVerifierV1{}, ErrConflict
	}
	return WorkerPermitVerifierV1{ref, key}, nil
}

type WorkerPermitInputV1 struct{ Permit, Signature, Checkpoint, CheckpointSignature []byte }
type workerPermitSnapshotV1 struct {
	raw, sig []byte
	p        WorkerPermitV1
}

func (a *ProtectedStrategySupervisorV1) verifyPermit(j ModeJournalV3, in WorkerPermitInputV1, phase string, now int64) (workerPermitSnapshotV1, error) {
	var z workerPermitSnapshotV1
	if a == nil || a.native == nil || len(in.Permit) == 0 || len(in.Permit) > 8192 || len(in.Signature) != 64 ||
		len(in.Checkpoint) == 0 || len(in.Checkpoint) > 8192 || len(in.CheckpointSignature) != 64 {
		return z, ErrConflict
	}
	raw, sig, cp, cps := bytes.Clone(in.Permit), bytes.Clone(in.Signature), bytes.Clone(in.Checkpoint), bytes.Clone(in.CheckpointSignature)
	var p WorkerPermitV1
	if !canonicalNativeRequest(raw, 8192, &p) || !ed25519.Verify(a.verifier.key, append([]byte(WorkerPermitDomainV1), raw...), sig) ||
		p.Version != 1 || p.IssuerRole != WorkerPermitRoleV1 || p.SignerRef != a.verifier.signerRef || p.Phase != phase ||
		p.BotID != j.Plan.BotID || p.OwnerID != j.Plan.Owner || p.SpecSHA256 != j.Plan.SpecSHA || p.BotPlanID != j.PlanID ||
		p.Symbol != j.Plan.Symbol || p.ReleaseRef != j.Plan.ReleaseRef || p.ReleaseEpoch != j.Plan.ReleaseEpoch ||
		!identifier(p.PermitRef) || !identifier(p.WorkerID) || p.WorkerGeneration < 1 || p.FencedThrough != p.WorkerGeneration-1 ||
		!validDigest(p.WorkerLeaseSHA256) || !validDigest(p.WriterLeaseSHA256) || !validDigest(p.EvidenceSHA256) ||
		p.IssuedUnix < 1 || p.IssuedUnix > now || p.ExpiresUnix <= now {
		return z, ErrConflict
	}
	m, ok := decodeNativeCheckpointV3(cp, cps, a.native.cfg.CheckpointSigner, now)
	if !ok || m.CheckpointRef != p.CurrentCheckpointRef || m.ReleaseRef != p.ReleaseRef || m.ReleaseEpoch != p.ReleaseEpoch ||
		m.Symbol != p.Symbol || m.WriterID != p.WriterID || m.WriterGeneration != p.WriterGeneration ||
		m.SourceSequence != p.CurrentSourceSequence || m.BookSequence != p.CurrentBookSequence ||
		m.SourceSHA256 != p.CurrentSourceSHA256 || m.BookSHA256 != p.CurrentBookSHA256 || m.ExpiresUnix < p.ExpiresUnix {
		return z, ErrConflict
	}
	return workerPermitSnapshotV1{raw, sig, p}, nil
}
func permitEvidenceV1(p workerPermitSnapshotV1) string {
	return digest([]any{"bitdx-futures-v3-bot-worker-permit-v1", shaBytes(p.raw), shaBytes(p.sig)})
}

// A worker history is retained on the same immutable owner/plan journal.
// Every transition is an append-only marker, counted by Validate. No raw
// grant, checkpoint, token, custody or native books stored in bot state.
type ModeWorkerRunV1 struct {
	WorkerID          string `json:"workerId"`
	Generation        int64  `json:"generation"`
	WorkerLeaseSHA256 string `json:"workerLeaseSha256"`
	WriterID          string `json:"writerId"`
	WriterGeneration  int64  `json:"writerGeneration"`
	WriterLeaseSHA256 string `json:"writerLeaseSha256"`
	ClaimSHA256       string `json:"claimSha256"`
	ClaimDrain        bool   `json:"claimDrain,omitempty"`
	ClaimExpiresUnix  int64  `json:"claimExpiresUnix"`
	ReadySHA256       string `json:"readySha256,omitempty"`
	ReadyExpiresUnix  int64  `json:"readyExpiresUnix,omitempty"`
	DrainSHA256       string `json:"drainSha256,omitempty"`
	TerminalSHA256    string `json:"terminalSha256,omitempty"`
	HeldSHA256        string `json:"heldSha256,omitempty"`
}

func validateWorkerRunsV1(runs []ModeWorkerRunV1) (int64, bool) {
	if len(runs) > maxOrders {
		return 0, false
	}
	var n int64
	stopIntent := false
	seen := map[string]bool{}
	for i, r := range runs {
		if !identifier(r.WorkerID) || !identifier(r.WriterID) || r.Generation != int64(i)+1 || r.WriterGeneration < 1 ||
			!validDigest(r.WorkerLeaseSHA256) || !validDigest(r.WriterLeaseSHA256) || !validDigest(r.ClaimSHA256) || r.ClaimExpiresUnix < 1 ||
			(i > 0 && runs[i-1].HeldSHA256 == "" && runs[i-1].TerminalSHA256 == "") ||
			(r.ReadySHA256 == "" && r.ReadyExpiresUnix != 0) || (r.ReadySHA256 != "" && (r.ReadyExpiresUnix < 1 || r.ReadyExpiresUnix > r.ClaimExpiresUnix)) ||
			(stopIntent && !r.ClaimDrain) || (r.ClaimDrain && r.ReadySHA256 != "") ||
			(r.TerminalSHA256 != "" && r.DrainSHA256 == "") || (r.TerminalSHA256 != "" && r.HeldSHA256 != "") {
			return 0, false
		}
		stopIntent = stopIntent || r.ClaimDrain || r.DrainSHA256 != ""
		for _, h := range []string{r.ClaimSHA256, r.ReadySHA256, r.DrainSHA256, r.TerminalSHA256, r.HeldSHA256} {
			if h != "" {
				if !validDigest(h) || seen[h] {
					return 0, false
				}
				seen[h] = true
				n++
			}
		}
	}
	return n, true
}
func workerMatches(p WorkerPermitV1, r ModeWorkerRunV1) bool {
	return p.WorkerID == r.WorkerID && p.WorkerGeneration == r.Generation && p.WorkerLeaseSHA256 == r.WorkerLeaseSHA256 &&
		p.WriterID == r.WriterID && p.WriterGeneration == r.WriterGeneration && p.WriterLeaseSHA256 == r.WriterLeaseSHA256 && p.ExpiresUnix <= r.ClaimExpiresUnix
}
func currentWorker(j ModeJournalV3) (ModeWorkerRunV1, bool) {
	if len(j.WorkerRuns) == 0 {
		return ModeWorkerRunV1{}, false
	}
	return j.WorkerRuns[len(j.WorkerRuns)-1], true
}
func workerStopIntentV1(j ModeJournalV3) bool {
	for _, r := range j.WorkerRuns {
		if r.ClaimDrain || r.DrainSHA256 != "" {
			return true
		}
	}
	return false
}

// Status compatibility is structural only; a persisted RUNNING value is
// not a live-worker lease/readback. The actual supervisor revalidates it.
func WorkerStatusCompatibleV1(j ModeJournalV3, status models.Status) bool {
	r, ok := currentWorker(j)
	switch status {
	case models.StatusError:
		return true
	case models.StatusRunning:
		return ok && !workerStopIntentV1(j) && r.ReadySHA256 != "" && r.DrainSHA256 == "" && r.HeldSHA256 == "" && r.TerminalSHA256 == ""
	case models.StatusStopped:
		return ok && r.TerminalSHA256 != "" && r.HeldSHA256 == ""
	default:
		return false
	}
}

type WorkerAggregateV1 struct {
	digest, planID    string
	revision, expires int64
	terminal          bool
	pin               w.OwnerModeRecoveryPinV3
}

// WorkerTransitionV1 can only be constructed by the protected supervisor
// after actual signature/current-checkpoint verification or by its owned
// worker holding the exact run identity on failure. Its zero value refuses.
type WorkerTransitionV1 struct {
	phase     string
	permit    workerPermitSnapshotV1
	aggregate WorkerAggregateV1
	holdRun   ModeWorkerRunV1
}

func ApplyWorkerTransitionV1(b *models.Bot, j ModeJournalV3, t WorkerTransitionV1, now time.Time) (ModeJournalV3, models.Status, error) {
	var zero ModeJournalV3
	if j.Validate(b) != nil {
		return zero, models.StatusError, ErrConflict
	}
	n := j
	n.WorkerRuns = append([]ModeWorkerRunV1(nil), j.WorkerRuns...)
	r, has := currentWorker(j)
	if t.phase == "HOLD" {
		if !has || r != t.holdRun || r.TerminalSHA256 != "" || r.HeldSHA256 != "" {
			return zero, models.StatusError, ErrConflict
		}
		r.HeldSHA256 = digest([]any{"bitdx-bot-worker-hold-v1", r.ClaimSHA256, j.Revision})
		n.WorkerRuns[len(n.WorkerRuns)-1] = r
		n.Revision++
	} else {
		p := t.permit.p
		if len(t.permit.raw) == 0 || len(t.permit.sig) != 64 || p.Phase != t.phase || p.ExpiresUnix <= now.Unix() ||
			p.BotID != j.Plan.BotID || p.OwnerID != j.Plan.Owner || p.BotPlanID != j.PlanID || p.SpecSHA256 != j.Plan.SpecSHA {
			return zero, models.StatusError, ErrConflict
		}
		h := permitEvidenceV1(t.permit)
		switch t.phase {
		case "CLAIM", "CLAIM_DRAIN":
			if workerStopIntentV1(j) && t.phase != "CLAIM_DRAIN" {
				return zero, models.StatusError, ErrConflict
			}
			if len(n.WorkerRuns) >= maxOrders || p.WorkerGeneration != int64(len(n.WorkerRuns))+1 || p.FencedThrough != p.WorkerGeneration-1 ||
				(has && r.TerminalSHA256 != "") {
				return zero, models.StatusError, ErrConflict
			}
			// A new independently signed fence may supersede an older unresolved
			// local worker; it does not clear any native dispatch or result markers.
			if has && r.HeldSHA256 == "" {
				r.HeldSHA256 = digest([]any{"bitdx-bot-worker-superseded-v1", r.ClaimSHA256, h})
				n.WorkerRuns[len(n.WorkerRuns)-1] = r
				n.Revision++
			}
			n.WorkerRuns = append(n.WorkerRuns, ModeWorkerRunV1{WorkerID: p.WorkerID, Generation: p.WorkerGeneration, WorkerLeaseSHA256: p.WorkerLeaseSHA256, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, WriterLeaseSHA256: p.WriterLeaseSHA256, ClaimSHA256: h, ClaimDrain: t.phase == "CLAIM_DRAIN", ClaimExpiresUnix: p.ExpiresUnix})
			n.Revision++
		case "READY", "DRAIN", "TERMINAL":
			if !has || !workerMatches(p, r) || r.HeldSHA256 != "" || r.TerminalSHA256 != "" || r.ClaimExpiresUnix <= now.Unix() {
				return zero, models.StatusError, ErrConflict
			}
			if t.phase == "DRAIN" {
				if r.DrainSHA256 != "" {
					return zero, models.StatusError, ErrConflict
				}
				r.DrainSHA256 = h
			} else {
				a := t.aggregate
				if !validDigest(a.digest) || a.planID != j.PlanID || a.revision != j.Revision || p.EvidenceSHA256 != a.digest || a.pin.CurrentCheckpointRef != p.CurrentCheckpointRef ||
					a.pin.CurrentSourceSequence != p.CurrentSourceSequence || a.pin.CurrentBookSequence != p.CurrentBookSequence ||
					a.pin.CurrentSourceSHA256 != p.CurrentSourceSHA256 || a.pin.CurrentBookSHA256 != p.CurrentBookSHA256 ||
					a.pin.WriterID != p.WriterID || a.pin.WriterGeneration != p.WriterGeneration || a.pin.LeaseSHA256 != p.WriterLeaseSHA256 ||
					a.pin.ExpiresUnix <= now.Unix() || a.expires <= now.Unix() {
					return zero, models.StatusError, ErrConflict
				}
				if t.phase == "READY" {
					if a.terminal || workerStopIntentV1(j) || r.DrainSHA256 != "" || r.ReadySHA256 != "" {
						return zero, models.StatusError, ErrConflict
					}
					for _, e := range j.Entries {
						if e.OpeningRecoverySHA == "" || observedNativeOriginal(e.OpeningDirectSHA, e.OpeningConsumptionSHA) == "" || e.CancelDispatchSHA != "" {
							return zero, models.StatusError, ErrUnknown
						}
					}
					r.ReadySHA256 = h
					r.ReadyExpiresUnix = p.ExpiresUnix
				} else {
					if !a.terminal || r.DrainSHA256 == "" {
						return zero, models.StatusError, ErrConflict
					}
					r.TerminalSHA256 = h
				}
			}
			n.WorkerRuns[len(n.WorkerRuns)-1] = r
			n.Revision++
		default:
			return zero, models.StatusError, ErrConflict
		}
	}
	if n.Validate(b) != nil {
		return zero, models.StatusError, ErrConflict
	}
	if t.phase == "READY" {
		return n, models.StatusRunning, nil
	}
	if t.phase == "TERMINAL" {
		return n, models.StatusStopped, nil
	}
	return n, models.StatusError, nil
}

// Exact provider contract for a separately admitted strategy worker. The
// implementation must retain original protected request and response bytes;
// these typed methods never grant authority themselves. Every returned
// operation still goes through the dedicated concrete native client, bot
// grant and independent checkpoint/current recovery verification.
type ProtectedWorkerSlotV1 struct {
	BotID, OwnerID, SpecSHA256, PlanID, WorkerID, WorkerLeaseSHA256, ClientID, OrderID string
	WorkerGeneration                                                                   int64
	Index                                                                              int
}
type ProtectedNativeTaskV1 struct {
	Dispatch    NativeDispatchV3
	WriterLease string
}
type ProtectedNativeObservationV1 struct {
	Dispatch                        NativeDispatchV3
	Pin                             w.OwnerModeRecoveryPinV3
	Checkpoint, CheckpointSignature []byte
	Reply                           w.AtomicV3SignedObservationReply
}
type ProtectedWorkerCurrentV1 struct {
	Opening []ProtectedNativeObservationV1
	Cancel  []ProtectedNativeObservationV1
}
type ProtectedStrategyProviderV1 interface {
	Opening(context.Context, ProtectedWorkerSlotV1) (ProtectedNativeTaskV1, error)
	Cancel(context.Context, ProtectedWorkerSlotV1) (ProtectedNativeTaskV1, error)
	ObserveOpening(context.Context, ProtectedWorkerSlotV1) (ProtectedNativeObservationV1, error)
	ObserveCancel(context.Context, ProtectedWorkerSlotV1) (ProtectedNativeObservationV1, error)
	// Actual separately signed positive protected global consumption read.
	// Absence/unknown is an error, never an instruction to resend.
	Consumed(context.Context, ProtectedWorkerSlotV1, string) (ProtectedBotConsumptionObservationV1, error)
	// Same independently admitted current head for the complete exact roster.
	CurrentRoster(context.Context, ProtectedWorkerSlotV1, bool) (ProtectedWorkerCurrentV1, error)
	// The actual separately authorized issuer signs each phase and exact
	// evidence scope, not an unsigned client projection.
	WorkerPhase(context.Context, ProtectedWorkerSlotV1, string, string) (WorkerPermitInputV1, error)
}
type ProtectedWorkerStoreV1 interface {
	ReadFuturesWorkerV1(context.Context, string, string) (ModeJournalV3, models.Status, error)
	TransitionFuturesWorkerV1(context.Context, string, string, string, int64, WorkerTransitionV1) (ModeJournalV3, error)
}
type ProtectedStrategySupervisorV1 struct {
	native   *NativeBotCoordinatorV3
	store    ProtectedWorkerStoreV1
	provider ProtectedStrategyProviderV1
	verifier WorkerPermitVerifierV1
	mu       sync.Mutex
	active   bool
}

func nilWorkerDependency(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Func, reflect.Interface, reflect.Slice, reflect.Chan:
		return r.IsNil()
	}
	return false
}
func NewProtectedStrategySupervisorV1(native *NativeBotCoordinatorV3, provider ProtectedStrategyProviderV1, v WorkerPermitVerifierV1) (*ProtectedStrategySupervisorV1, error) {
	if native == nil || !native.cfg.Enabled || nilWorkerDependency(provider) || !workerSignerIndependentV1(native.cfg, v) {
		return nil, ErrConflict
	}
	store, ok := native.store.(ProtectedWorkerStoreV1)
	if !ok || nilWorkerDependency(store) {
		return nil, ErrConflict
	}
	return &ProtectedStrategySupervisorV1{native: native, store: store, provider: provider, verifier: v}, nil
}
func workerSignerIndependentV1(c NativeBotV3Config, v WorkerPermitVerifierV1) bool {
	if len(v.key) != 32 || !identifier(v.signerRef) || bytes.Equal(v.key, make([]byte, 32)) ||
		bytes.Equal(v.key, c.CheckpointSigner) || bytes.Equal(v.key, c.OpeningVerifier.publicKey) || bytes.Equal(v.key, c.CancelVerifier.publicKey) ||
		shaBytes(v.key) == c.RecoverySignerSHA256 || shaBytes(v.key) == c.ConsumptionSignerSHA256 ||
		v.signerRef == c.CheckpointSignerRef || v.signerRef == c.RecoverySignerRef || v.signerRef == c.ConsumptionSignerRef ||
		v.signerRef == c.OpeningVerifier.issuerRef || v.signerRef == c.CancelVerifier.issuerRef {
		return false
	}
	for _, p := range c.HistoricalGrantPins {
		if v.signerRef == p.IssuerRef || bytes.Equal(v.key, p.PublicKey) {
			return false
		}
	}
	return true
}
func slotFor(j ModeJournalV3, r ModeWorkerRunV1, i int) ProtectedWorkerSlotV1 {
	s := ProtectedWorkerSlotV1{BotID: j.Plan.BotID, OwnerID: j.Plan.Owner, SpecSHA256: j.Plan.SpecSHA, PlanID: j.PlanID, WorkerID: r.WorkerID, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WorkerGeneration: r.Generation, Index: i}
	if i >= 0 && i < len(j.Entries) {
		s.ClientID = j.Entries[i].ClientID
		s.OrderID = j.Entries[i].OrderID
	}
	return s
}
func sameCurrentWorkerPin(a, b w.OwnerModeRecoveryPinV3) bool {
	return a.ReleaseRef == b.ReleaseRef && a.ReleaseEpoch == b.ReleaseEpoch && a.Symbol == b.Symbol && a.WriterID == b.WriterID && a.WriterGeneration == b.WriterGeneration &&
		a.LeaseSHA256 == b.LeaseSHA256 && a.CurrentCheckpointRef == b.CurrentCheckpointRef && a.CurrentSourceSequence == b.CurrentSourceSequence && a.CurrentBookSequence == b.CurrentBookSequence &&
		a.CurrentSourceSHA256 == b.CurrentSourceSHA256 && a.CurrentBookSHA256 == b.CurrentBookSHA256 && a.ExpiresUnix == b.ExpiresUnix && a.RecoverySignerRef == b.RecoverySignerRef &&
		a.CheckpointSignerRef == b.CheckpointSignerRef && a.CheckpointSignerSHA256 == b.CheckpointSignerSHA256 && bytes.Equal(a.RecoverySigner, b.RecoverySigner)
}

func (a *ProtectedStrategySupervisorV1) verifyAggregate(j ModeJournalV3, r ModeWorkerRunV1, b ProtectedWorkerCurrentV1, terminal bool, now time.Time) (WorkerAggregateV1, error) {
	var z WorkerAggregateV1
	if len(b.Opening) != len(j.Entries) || len(b.Cancel) > len(j.Entries) || (!terminal && len(b.Cancel) != 0) {
		return z, ErrConflict
	}
	var pin w.OwnerModeRecoveryPinV3
	var book []w.OwnerModeRecoveryBookRowV3
	havePin, haveBook := false, false
	var minExpiry int64
	noteExpiry := func(x int64) bool {
		if x <= now.Unix() {
			return false
		}
		if minExpiry == 0 || x < minExpiry {
			minExpiry = x
		}
		return true
	}
	parts := make([]string, 0, 2*len(j.Entries))
	resting := map[string]int64{}
	cancelIdx := map[string]int{}
	for i, e := range j.Entries {
		if observedNativeOriginal(e.OpeningDirectSHA, e.OpeningConsumptionSHA) == "" || e.OpeningRecoverySHA == "" || e.OpeningDispatchSHA == "" {
			return z, ErrUnknown
		}
		ob := b.Opening[i]
		if ob.Dispatch.sha != e.OpeningDispatchSHA || ob.Dispatch.path != w.AtomicV3BotOpenPath || shaBytes(ob.Dispatch.plan) != e.NativePlanSHA {
			return z, ErrConflict
		}
		snap, err := a.native.SnapshotRecovery(ob.Dispatch, ob.Pin, ob.Checkpoint, ob.CheckpointSignature, ob.Reply)
		if err != nil {
			return z, err
		}
		if snap.pin.WriterID != r.WriterID || snap.pin.WriterGeneration != r.WriterGeneration || snap.pin.LeaseSHA256 != r.WriterLeaseSHA256 {
			return z, ErrConflict
		}
		if !havePin {
			pin = snap.pin
			havePin = true
		} else if !sameCurrentWorkerPin(pin, snap.pin) {
			return z, ErrConflict
		}
		v, err := w.VerifyOwnerModeRecoveryV3(snap.pin, snap.plan, snap.reader, snap.manifest, snap.signature, now.Unix())
		if err != nil {
			return z, ErrConflict
		}
		exp, ok := v.ObservationExpiresUnix()
		if !ok || !noteExpiry(exp) {
			return z, ErrUnknown
		}
		raw, ok := v.OriginalOutcome()
		if !ok || shaBytes(raw) != e.NativeOutcomeSHA {
			return z, ErrConflict
		}
		p, err := w.DecodeOwnerModePlanV3(snap.plan)
		if err != nil || p.Intent.OrderID != e.OrderID {
			return z, ErrConflict
		}
		out, err := w.DecodeOwnerModeOutcomeV3(raw, p)
		if err != nil || out.Outcome != "COMMITTED" {
			return z, ErrUnknown
		}
		resting[e.OrderID] = out.RestingRaw
		if out.RestingRaw > 0 {
			cancelIdx[e.OrderID] = i
		}
		if _, rows, ok := v.CurrentBook(); ok {
			book = rows
			haveBook = true
		}
		parts = append(parts, digest([]any{"OPEN", e.OrderID, e.OpeningDispatchSHA, shaBytes(raw), shaBytes(snap.reader), shaBytes(snap.manifest), shaBytes(snap.signature)}))
	}
	if terminal {
		if len(b.Cancel) != len(cancelIdx) {
			return z, ErrUnknown
		}
		seen := map[string]bool{}
		for _, ob := range b.Cancel {
			p, err := w.DecodeAtomicV3CancelPlan(ob.Dispatch.plan)
			if err != nil {
				return z, ErrConflict
			}
			i, ok := cancelIdx[p.First.OrderID]
			if !ok || seen[p.First.OrderID] {
				return z, ErrConflict
			}
			seen[p.First.OrderID] = true
			e := j.Entries[i]
			if e.CancelDispatchSHA == "" || observedNativeOriginal(e.CancelDirectSHA, e.CancelConsumptionSHA) == "" || e.CancelRecoverySHA == "" || ob.Dispatch.sha != e.CancelDispatchSHA ||
				ob.Dispatch.path != w.AtomicV3BotCancelPath || shaBytes(ob.Dispatch.plan) != e.NativeExitPlanSHA {
				return z, ErrUnknown
			}
			snap, err := a.native.SnapshotRecovery(ob.Dispatch, ob.Pin, ob.Checkpoint, ob.CheckpointSignature, ob.Reply)
			if err != nil || !sameCurrentWorkerPin(pin, snap.pin) {
				return z, ErrConflict
			}
			v, err := w.VerifyAtomicV3ExitRecovery(snap.pin, snap.plan, snap.reader, snap.manifest, snap.signature, now.Unix())
			if err != nil {
				return z, ErrConflict
			}
			exp, ok := v.ObservationExpiresUnix()
			if !ok || !noteExpiry(exp) {
				return z, ErrUnknown
			}
			raw, ok := v.OriginalReceipt()
			if !ok || shaBytes(raw) != e.NativeExitReceiptSHA {
				return z, ErrConflict
			}
			if _, rows, ok := v.CurrentBook(); ok {
				book = rows
				haveBook = true
			}
			parts = append(parts, digest([]any{"CANCEL", e.OrderID, e.CancelDispatchSHA, shaBytes(raw), shaBytes(snap.reader), shaBytes(snap.manifest), shaBytes(snap.signature)}))
		}
	}
	// Existing stock peer recovery only discloses a complete current Book
	// when one exact original post-image still matches current head. If no
	// such fresh image exists, never infer current order absence from old
	// receipts. A separate actual current complete Book producer is needed.
	if !havePin || !haveBook || pin.ExpiresUnix <= now.Unix() {
		return z, ErrUnknown
	}
	rows := map[string]w.OwnerModeRecoveryBookRowV3{}
	for _, row := range book {
		rows[row.ID] = row
	}
	for _, e := range j.Entries {
		row, exists := rows[e.OrderID]
		if terminal || resting[e.OrderID] == 0 {
			if exists {
				return z, ErrConflict
			}
		} else if !exists || row.Account != j.Plan.Owner || row.ClientID != e.ClientID || row.RemainingRaw < 1 || row.RemainingRaw > resting[e.OrderID] {
			return z, ErrUnknown
		}
	}
	return WorkerAggregateV1{digest: digest([]any{"bitdx-futures-v3-bot-worker-aggregate-v1", j.PlanID, terminal, pin.CurrentCheckpointRef, pin.CurrentSourceSHA256, pin.CurrentBookSHA256, parts}), planID: j.PlanID, revision: j.Revision, expires: minExpiry, terminal: terminal, pin: pin}, nil
}
func (a *ProtectedStrategySupervisorV1) apply(ctx context.Context, j ModeJournalV3, t WorkerTransitionV1) (ModeJournalV3, error) {
	if ctx == nil || ctx.Err() != nil {
		return ModeJournalV3{}, ErrConflict
	}
	return a.store.TransitionFuturesWorkerV1(ctx, j.Plan.BotID, j.Plan.Owner, j.PlanID, j.Revision, t)
}
func (a *ProtectedStrategySupervisorV1) observe(ctx context.Context, j ModeJournalV3, i int, o ProtectedNativeObservationV1) (ModeJournalV3, error) {
	return a.native.ObserveCurrent(ctx, j, i, o.Dispatch, o.Pin, o.Checkpoint, o.CheckpointSignature, o.Reply)
}
func (a *ProtectedStrategySupervisorV1) ownedScope(j ModeJournalV3, r ModeWorkerRunV1, d NativeDispatchV3) bool {
	return d.botID == j.Plan.BotID && d.owner == j.Plan.Owner && d.specSHA == j.Plan.SpecSHA && d.symbol == j.Plan.Symbol &&
		d.release == j.Plan.ReleaseRef && d.epoch == j.Plan.ReleaseEpoch && d.writer == r.WriterID && d.generation == r.WriterGeneration && d.leaseSHA == r.WriterLeaseSHA256
}

// Hold on own actual generation, never overwrite a successor. This is
// a metadata-only safety transition; no compensation or cancellation.
func (a *ProtectedStrategySupervisorV1) hold(ctx context.Context, claim ModeWorkerRunV1) error {
	if ctx == nil {
		return ErrUnknown
	}
	cc, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	j, _, e := a.store.ReadFuturesWorkerV1(cc, a.native.cfg.BotID, a.native.cfg.OwnerID)
	if e != nil {
		return ErrUnknown
	}
	r, ok := currentWorker(j)
	if !ok || r.Generation != claim.Generation || r.ClaimSHA256 != claim.ClaimSHA256 {
		return ErrUnknown
	}
	if r.HeldSHA256 != "" || r.TerminalSHA256 != "" {
		return nil
	}
	_, e = a.apply(cc, j, WorkerTransitionV1{phase: "HOLD", holdRun: r})
	return e
}
func stopPending(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

// Run is the actual one-owned protected worker entry point (unmounted).
// It restores only the exact durable owner/plan journal, claims a new
// independently fenced worker generation, performs the immutable start
// roster serially, and enters an owned monitor loop only after all effects
// plus a fresh aggregate signed current Book/worker scope are proven.
// A closed stop channel requests a protected drain: no further openings,
// then dedicated native CANCEL for exact required resting orders. Every
// uncertainty preserves evidence and holds. A lost direct ACK is eligible
// only for the independently scoped signed positive global consumption
// readback; never send again simply because no reply is available.
func (a *ProtectedStrategySupervisorV1) Run(ctx context.Context, claimPermit WorkerPermitInputV1, stop <-chan struct{}) (ret error) {
	if a == nil || ctx == nil || ctx.Err() != nil || stop == nil {
		return ErrConflict
	}
	a.mu.Lock()
	if a.active {
		a.mu.Unlock()
		return ErrConflict
	}
	a.active = true
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.active = false; a.mu.Unlock() }()
	j, _, e := a.store.ReadFuturesWorkerV1(ctx, a.native.cfg.BotID, a.native.cfg.OwnerID)
	if e != nil || j.Plan.BotID != a.native.cfg.BotID || j.Plan.Owner != a.native.cfg.OwnerID || j.Plan.SpecSHA != a.native.cfg.SpecSHA256 ||
		j.Plan.ReleaseRef != a.native.cfg.ReleaseRef || j.Plan.ReleaseEpoch != a.native.cfg.ReleaseEpoch || j.Plan.Symbol != a.native.cfg.Symbol {
		return ErrConflict
	}
	var choice WorkerPermitV1
	if !canonicalNativeRequest(claimPermit.Permit, 8192, &choice) || (choice.Phase != "CLAIM" && choice.Phase != "CLAIM_DRAIN") {
		return ErrConflict
	}
	if workerStopIntentV1(j) && choice.Phase != "CLAIM_DRAIN" {
		return ErrConflict
	}
	for _, entry := range j.Entries {
		if entry.CancelGrantSHA != "" && choice.Phase != "CLAIM_DRAIN" {
			return ErrConflict
		}
	}
	permit, e := a.verifyPermit(j, claimPermit, choice.Phase, time.Now().Unix())
	if e != nil {
		return e
	}
	j, e = a.apply(ctx, j, WorkerTransitionV1{phase: choice.Phase, permit: permit})
	if e != nil {
		return e
	}
	run, ok := currentWorker(j)
	if !ok {
		return ErrUnknown
	}
	defer func() {
		if ret != nil && a.hold(ctx, run) != nil {
			ret = ErrUnknown
		}
	}()
	workerCtx, cancel := context.WithDeadline(ctx, time.Unix(run.ClaimExpiresUnix, 0))
	defer cancel()
	if choice.Phase == "CLAIM_DRAIN" {
		return a.drainOwned(workerCtx, j, run, digest([]any{"bitdx-worker-drain-resume-v1", j.PlanID, run.ClaimSHA256, j.Revision}))
	}
	for i := range j.Entries {
		if workerCtx.Err() != nil {
			return ErrUnknown
		}
		if stopPending(stop) {
			return a.drainOwned(workerCtx, j, run, digest([]any{"bitdx-worker-drain-initial-v1", j.PlanID, run.ClaimSHA256, j.Revision}))
		}
		entry := j.Entries[i]
		req := slotFor(j, run, i)
		if entry.OpeningDispatchSHA == "" {
			if entry.NativeOutcomeSHA != "" {
				return ErrUnknown
			}
			task, e := a.provider.Opening(workerCtx, req)
			if e != nil {
				return ErrUnknown
			}
			if !a.ownedScope(j, run, task.Dispatch) || task.Dispatch.path != w.AtomicV3BotOpenPath {
				return ErrConflict
			}
			if stopPending(stop) {
				return a.drainOwned(workerCtx, j, run, digest([]any{"bitdx-worker-drain-initial-v1", j.PlanID, run.ClaimSHA256, j.Revision}))
			}
			j, e = a.native.Execute(workerCtx, j, i, task.Dispatch, task.WriterLease)
			if e != nil {
				return e
			}
		}
		entry = j.Entries[i]
		if observedNativeOriginal(entry.OpeningDirectSHA, entry.OpeningConsumptionSHA) == "" {
			o, e := a.provider.Consumed(workerCtx, req, "OPEN")
			if e != nil || o.Dispatch.sha != entry.OpeningDispatchSHA {
				return ErrUnknown
			}
			j, e = a.native.RecoverConsumed(workerCtx, j, i, o)
			if e != nil {
				return e
			}
			entry = j.Entries[i]
		}
		if entry.OpeningRecoverySHA == "" {
			o, e := a.provider.ObserveOpening(workerCtx, req)
			if e != nil {
				return ErrUnknown
			}
			if !a.ownedScope(j, run, o.Dispatch) || o.Dispatch.sha != entry.OpeningDispatchSHA || o.Dispatch.path != w.AtomicV3BotOpenPath {
				return ErrConflict
			}
			j, e = a.observe(workerCtx, j, i, o)
			if e != nil {
				return e
			}
		}
		if j.Entries[i].OpeningRecoverySHA == "" {
			return ErrUnknown
		}
	}
	if workerCtx.Err() != nil {
		return ErrUnknown
	}
	if stopPending(stop) {
		return a.drainOwned(workerCtx, j, run, digest([]any{"bitdx-worker-drain-initial-v1", j.PlanID, run.ClaimSHA256, j.Revision}))
	}
	group := slotFor(j, run, -1)
	batch, e := a.provider.CurrentRoster(workerCtx, group, false)
	if e != nil {
		return ErrUnknown
	}
	initial, e := a.verifyAggregate(j, run, batch, false, time.Now().UTC())
	if e != nil {
		return e
	}
	readyIn, e := a.provider.WorkerPhase(workerCtx, group, "READY", initial.digest)
	if e != nil {
		return ErrUnknown
	}
	ready, e := a.verifyPermit(j, readyIn, "READY", time.Now().Unix())
	if e != nil {
		return e
	}
	if workerCtx.Err() != nil {
		return ErrUnknown
	}
	if stopPending(stop) {
		return a.drainOwned(workerCtx, j, run, initial.digest)
	}
	j, e = a.apply(workerCtx, j, WorkerTransitionV1{phase: "READY", permit: ready, aggregate: initial})
	if e != nil {
		return e
	}
	run, ok = currentWorker(j)
	if !ok {
		return ErrUnknown
	}
	// Worker is now genuinely alive in this synchronous, exclusive loop.
	// It monitors the independently permitted fixed-plan scope; it does
	// not invoke older dynamic Grid/DCA/TWAP legacy strategy submissions.
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
monitor:
	for {
		select {
		case <-workerCtx.Done():
			return ErrUnknown
		case <-stop:
			break monitor
		case <-ticker.C:
			current, status, e := a.store.ReadFuturesWorkerV1(workerCtx, j.Plan.BotID, j.Plan.Owner)
			if e != nil || status != models.StatusRunning || current.PlanID != j.PlanID || current.Revision != j.Revision {
				return ErrUnknown
			}
			actual, ok := currentWorker(current)
			if !ok || actual != run || run.ReadyExpiresUnix <= time.Now().Unix() {
				return ErrUnknown
			}
			hb, e := a.provider.WorkerPhase(workerCtx, group, "HEARTBEAT", initial.digest)
			if e != nil {
				return ErrUnknown
			}
			live, e := a.verifyPermit(j, hb, "HEARTBEAT", time.Now().Unix())
			if e != nil || !workerMatches(live.p, run) || live.p.EvidenceSHA256 != initial.digest {
				return ErrUnknown
			}
		}
	}
	return a.drainOwned(workerCtx, j, run, initial.digest)
}
func (a *ProtectedStrategySupervisorV1) drainOwned(workerCtx context.Context, j ModeJournalV3, run ModeWorkerRunV1, drainEvidence string) error {
	group := slotFor(j, run, -1)
	// The only owned submission loop is drained; no pending/open goroutine
	// can send new orders. A separate authorized DRAIN permit is required.
	drainIn, e := a.provider.WorkerPhase(workerCtx, group, "DRAIN", drainEvidence)
	if e != nil {
		return ErrUnknown
	}
	drain, e := a.verifyPermit(j, drainIn, "DRAIN", time.Now().Unix())
	if e != nil || drain.p.EvidenceSHA256 != drainEvidence {
		return ErrConflict
	}
	j, e = a.apply(workerCtx, j, WorkerTransitionV1{phase: "DRAIN", permit: drain})
	if e != nil {
		return e
	}
	run, ok := currentWorker(j)
	if !ok {
		return ErrUnknown
	}
	// Use the independently verified original opening outcomes to identify
	// the exact resting obligations. Current CANCEL grant binds native
	// owner/order/version/remaining quantity/custody. Never infer absence
	// from a failed request or a prior fill; require terminal original.
	drainCtx, drainCancel := context.WithDeadline(workerCtx, time.Unix(drain.p.ExpiresUnix, 0))
	defer drainCancel()
	unresolved := false
	for i := range j.Entries {
		entry := j.Entries[i]
		if entry.OpeningDispatchSHA == "" {
			unresolved = true
			continue
		}
		if observedNativeOriginal(entry.OpeningDirectSHA, entry.OpeningConsumptionSHA) == "" {
			o, e := a.provider.Consumed(drainCtx, slotFor(j, run, i), "OPEN")
			if e != nil || o.Dispatch.sha != entry.OpeningDispatchSHA {
				unresolved = true
				continue
			}
			j, e = a.native.RecoverConsumed(drainCtx, j, i, o)
			if e != nil {
				return ErrUnknown
			}
			entry = j.Entries[i]
		}
		if entry.OpeningRecoverySHA == "" {
			o, e := a.provider.ObserveOpening(drainCtx, slotFor(j, run, i))
			if e != nil || o.Dispatch.sha != entry.OpeningDispatchSHA ||
				!a.ownedScope(j, run, o.Dispatch) {
				unresolved = true
				continue
			}
			j, e = a.observe(drainCtx, j, i, o)
			if e != nil {
				return ErrUnknown
			}
		}
		ob, e := a.provider.ObserveOpening(drainCtx, slotFor(j, run, i))
		if e != nil {
			return ErrUnknown
		}
		snap, e := a.native.SnapshotRecovery(ob.Dispatch, ob.Pin, ob.Checkpoint, ob.CheckpointSignature, ob.Reply)
		if e != nil || ob.Dispatch.sha != j.Entries[i].OpeningDispatchSHA || !a.ownedScope(j, run, ob.Dispatch) {
			return ErrUnknown
		}
		v, e := w.VerifyOwnerModeRecoveryV3(snap.pin, snap.plan, snap.reader, snap.manifest, snap.signature, time.Now().Unix())
		if e != nil {
			return ErrUnknown
		}
		raw, ok := v.OriginalOutcome()
		if !ok || shaBytes(raw) != j.Entries[i].NativeOutcomeSHA {
			return ErrConflict
		}
		p, e := w.DecodeOwnerModePlanV3(snap.plan)
		if e != nil {
			return ErrConflict
		}
		out, e := w.DecodeOwnerModeOutcomeV3(raw, p)
		if e != nil || out.Outcome != "COMMITTED" {
			return ErrUnknown
		}
		if out.RestingRaw == 0 {
			continue
		}
		en := j.Entries[i]
		if en.CancelDispatchSHA == "" {
			task, e := a.provider.Cancel(drainCtx, slotFor(j, run, i))
			if e != nil {
				return ErrUnknown
			}
			if !a.ownedScope(j, run, task.Dispatch) || task.Dispatch.path != w.AtomicV3BotCancelPath {
				return ErrConflict
			}
			j, e = a.native.Execute(drainCtx, j, i, task.Dispatch, task.WriterLease)
			if e != nil {
				return e
			}
		}
		en = j.Entries[i]
		if observedNativeOriginal(en.CancelDirectSHA, en.CancelConsumptionSHA) == "" {
			o, e := a.provider.Consumed(drainCtx, slotFor(j, run, i), "CANCEL")
			if e != nil || o.Dispatch.sha != en.CancelDispatchSHA {
				return ErrUnknown
			}
			j, e = a.native.RecoverConsumed(drainCtx, j, i, o)
			if e != nil {
				return ErrUnknown
			}
			en = j.Entries[i]
		}
		if en.CancelRecoverySHA == "" {
			o, e := a.provider.ObserveCancel(drainCtx, slotFor(j, run, i))
			if e != nil {
				return ErrUnknown
			}
			if !a.ownedScope(j, run, o.Dispatch) || o.Dispatch.sha != en.CancelDispatchSHA || o.Dispatch.path != w.AtomicV3BotCancelPath {
				return ErrConflict
			}
			j, e = a.observe(drainCtx, j, i, o)
			if e != nil {
				return e
			}
		}
	}
	if unresolved {
		return ErrUnknown
	}
	final, e := a.provider.CurrentRoster(drainCtx, group, true)
	if e != nil {
		return ErrUnknown
	}
	terminal, e := a.verifyAggregate(j, run, final, true, time.Now().UTC())
	if e != nil {
		return e
	}
	stopIn, e := a.provider.WorkerPhase(drainCtx, group, "TERMINAL", terminal.digest)
	if e != nil {
		return ErrUnknown
	}
	stopped, e := a.verifyPermit(j, stopIn, "TERMINAL", time.Now().Unix())
	if e != nil {
		return e
	}
	_, e = a.apply(drainCtx, j, WorkerTransitionV1{phase: "TERMINAL", permit: stopped, aggregate: terminal})
	if e != nil {
		return ErrUnknown
	}
	return nil
}
