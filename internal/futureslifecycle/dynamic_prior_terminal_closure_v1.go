package futureslifecycle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/dex/bots/internal/models"
)

const DynamicPriorInventoryDomainV1 = "BITDX_FUTURES_BOT_PRIOR_SCOPE_INVENTORY_V1\n"
const DynamicPhysicalFenceDomainV1 = "BITDX_FUTURES_BOT_PHYSICAL_WORKER_FENCE_V1\n"
const DynamicPriorInventoryRoleV1 = "BOT_PRIOR_SCOPE_COMPLETE_INVENTORY_V1"
const DynamicPhysicalFenceRoleV1 = "BOT_PHYSICAL_WORKER_TERMINAL_FENCE_V1"

// New, explicitly external native authority contracts. The actual oldest
// release and legacy inventory producers/physical fence authority are not
// implemented or provisioned by existing current-order readers. These
// pins must come from independently admitted protected configuration, not
// values returned by a bot worker or selected from a signed response.
type DynamicPriorClosurePinsV1 struct {
	Inventory, PhysicalFence                                           DynamicStockSignerPinV1
	InventoryRole, FenceRole                                           string
	ApprovalRef, NativeCatalogRef, LegacyCatalogRef, WorkerRegistryRef string
	NativeCatalogSHA256, LegacyCatalogSHA256, WorkerRegistrySHA256     string
	BirthReceiptSHA256                                                 string // optional independently pinned fresh-root inception
}

type DynamicTerminalScopeV1 struct {
	BotID                     string `json:"botId"`
	OwnerID                   string `json:"ownerId"`
	SpecSHA256                string `json:"specSha256"`
	RootSHA256                string `json:"rootSha256"`
	ReleaseRef                string `json:"releaseRef"`
	ReleaseEpoch              int64  `json:"releaseEpoch"`
	Symbol                    string `json:"symbol"`
	Revision                  int64  `json:"revision"`
	WorkerID                  string `json:"workerId"`
	WorkerGeneration          int64  `json:"workerGeneration"`
	WorkerLeaseSHA256         string `json:"workerLeaseSha256"`
	WriterID                  string `json:"writerId"`
	WriterGeneration          int64  `json:"writerGeneration"`
	WriterLeaseSHA256         string `json:"writerLeaseSha256"`
	CheckpointRef             string `json:"checkpointRef"`
	SourceSequence            int64  `json:"sourceSequence"`
	BookSequence              int64  `json:"bookSequence"`
	SourceSHA256              string `json:"sourceSha256"`
	BookSHA256                string `json:"bookSha256"`
	CurrentRootProofSHA256    string `json:"currentRootProofSha256"`
	WorkerTerminalProofSHA256 string `json:"workerTerminalProofSha256"`
}

type DynamicPriorOrderEvidenceV1 struct {
	ReleaseRef                string `json:"releaseRef"`
	ReleaseEpoch              int64  `json:"releaseEpoch"`
	Symbol                    string `json:"symbol"`
	PriorSpecSHA256           string `json:"priorSpecSha256"`
	ObligationRef             string `json:"obligationRef"`
	Kind                      string `json:"kind"`  // ORDER, GRANT, or FINANCIAL_OBLIGATION
	State                     string `json:"state"` // terminal or explicitly preserved in approved custody
	OriginalEvidenceSHA256    string `json:"originalEvidenceSha256"`
	DispositionEvidenceSHA256 string `json:"dispositionEvidenceSha256"`
}
type DynamicPriorScopeReadV1 struct {
	Kind               string                        `json:"kind"` // NATIVE_OTHER_FUTURES_SCOPES or LEGACY_ALL_FUTURES
	CatalogRef         string                        `json:"catalogRef"`
	CatalogSHA256      string                        `json:"catalogSha256"`
	SnapshotRef        string                        `json:"snapshotRef"`
	CompleteReadSHA256 string                        `json:"completeReadSha256"`
	Complete           bool                          `json:"complete"`
	EntryCount         int                           `json:"entryCount"`
	UnknownCount       int                           `json:"unknownCount"`
	OpenOrders         int                           `json:"openOrders"`
	UnconsumedGrants   int                           `json:"unconsumedGrants"`
	PendingMutations   int                           `json:"pendingMutations"`
	Entries            []DynamicPriorOrderEvidenceV1 `json:"entries"`
}
type DynamicPriorInventoryV1 struct {
	Version            int                     `json:"version"`
	Role               string                  `json:"role"`
	SignerRef          string                  `json:"signerRef"`
	ApprovalRef        string                  `json:"approvalRef"`
	Nonce              string                  `json:"nonce"`
	Scope              DynamicTerminalScopeV1  `json:"scope"`
	Method             string                  `json:"method"`
	BirthReceiptSHA256 string                  `json:"birthReceiptSha256"`
	Native             DynamicPriorScopeReadV1 `json:"native"`
	Legacy             DynamicPriorScopeReadV1 `json:"legacy"`
	ObservedUnix       int64                   `json:"observedUnix"`
	ExpiresUnix        int64                   `json:"expiresUnix"`
}
type DynamicPhysicalWorkerEvidenceV1 struct {
	RootSHA256                  string `json:"rootSha256"` // prior or current exact native root; legacy stable registry identity
	WorkerID                    string `json:"workerId"`
	Generation                  int64  `json:"generation"`
	LeaseSHA256                 string `json:"leaseSha256"`
	ActualProcessIdentitySHA256 string `json:"actualProcessIdentitySha256"`
	ActualTerminalFenceSHA256   string `json:"actualTerminalFenceSha256"`
	State                       string `json:"state"`
}
type DynamicPhysicalWorkerFenceV1 struct {
	Version              int                               `json:"version"`
	Role                 string                            `json:"role"`
	SignerRef            string                            `json:"signerRef"`
	ApprovalRef          string                            `json:"approvalRef"`
	Nonce                string                            `json:"nonce"`
	Scope                DynamicTerminalScopeV1            `json:"scope"`
	InventoryProofSHA256 string                            `json:"inventoryProofSha256"`
	RegistryRef          string                            `json:"registryRef"`
	RegistrySHA256       string                            `json:"registrySha256"`
	CompleteReadSHA256   string                            `json:"completeReadSha256"`
	Complete             bool                              `json:"complete"`
	ActiveWorkers        int                               `json:"activeWorkers"`
	UnknownWorkers       int                               `json:"unknownWorkers"`
	FencedThrough        int64                             `json:"fencedThrough"`
	WorkerCount          int                               `json:"workerCount"`
	Workers              []DynamicPhysicalWorkerEvidenceV1 `json:"workers"`
	ObservedUnix         int64                             `json:"observedUnix"`
	ExpiresUnix          int64                             `json:"expiresUnix"`
}

type DynamicPriorClosureRequestV1 struct {
	Scope                                                                              DynamicTerminalScopeV1
	ApprovalRef, NativeCatalogRef, LegacyCatalogRef, WorkerRegistryRef                 string
	NativeCatalogSHA256, LegacyCatalogSHA256, WorkerRegistrySHA256, BirthReceiptSHA256 string
	ExpiresUnix                                                                        int64
}
type DynamicPriorClosureInputsV1 struct{ Inventory, InventorySignature, Fence, FenceSignature []byte }
type DynamicPriorClosureSourceV1 interface {
	ObservePriorScopeAndPhysicalFence(context.Context, DynamicPriorClosureRequestV1) (DynamicPriorClosureInputsV1, error)
}

// Separate CAS capability so other existing test/providers do not acquire
// terminal authority from an unrelated generic store transition.
type DynamicTerminalClosureStoreV1 interface {
	CompleteDynamicTerminalV1(context.Context, int64, DynamicTerminalClosureTransitionV1) (DynamicStrategyJournalV1, error)
}
type ProtectedDynamicTerminalClosureV1 struct {
	root   *ProtectedDynamicRootTerminalV1
	source DynamicPriorClosureSourceV1
	store  DynamicTerminalClosureStoreV1
	pins   DynamicPriorClosurePinsV1
}

func NewProtectedDynamicTerminalClosureV1(root *ProtectedDynamicRootTerminalV1, source DynamicPriorClosureSourceV1, p DynamicPriorClosurePinsV1) (*ProtectedDynamicTerminalClosureV1, error) {
	if root == nil || root.stock == nil || root.stock.native == nil || nilWorkerDependency(source) || p.InventoryRole != DynamicPriorInventoryRoleV1 || p.FenceRole != DynamicPhysicalFenceRoleV1 ||
		!identifier(p.ApprovalRef) || !identifier(p.NativeCatalogRef) || !identifier(p.LegacyCatalogRef) || !identifier(p.WorkerRegistryRef) || p.NativeCatalogRef == p.LegacyCatalogRef || p.NativeCatalogRef == p.WorkerRegistryRef || p.LegacyCatalogRef == p.WorkerRegistryRef ||
		!validDigest(p.NativeCatalogSHA256) || !validDigest(p.LegacyCatalogSHA256) || !validDigest(p.WorkerRegistrySHA256) || (p.BirthReceiptSHA256 != "" && !validDigest(p.BirthReceiptSHA256)) {
		return nil, ErrConflict
	}
	stock := root.stock
	m := StrategyMarketVerifierV1{ref: stock.rosterMarket.Ref, key: stock.rosterMarket.Key}
	take := func(x DynamicStockSignerPinV1) (DynamicStockSignerPinV1, bool) {
		k, ok := dynamicMakerRosterSignerPinV1(stock.native.cfg, stock.pins, stock.rosterWorker, m, x)
		return k, ok && k.Ref != stock.rosterPin.Ref && k.Ref != root.pin.Ref && !bytes.Equal(k.Key, stock.rosterPin.Key) && !bytes.Equal(k.Key, root.pin.Key)
	}
	var ok bool
	if p.Inventory, ok = take(p.Inventory); !ok {
		return nil, ErrConflict
	}
	if p.PhysicalFence, ok = take(p.PhysicalFence); !ok || p.Inventory.Ref == p.PhysicalFence.Ref || bytes.Equal(p.Inventory.Key, p.PhysicalFence.Key) {
		return nil, ErrConflict
	}
	st, ok := stock.store.(DynamicTerminalClosureStoreV1)
	if !ok || nilWorkerDependency(st) {
		return nil, ErrConflict
	}
	return &ProtectedDynamicTerminalClosureV1{root, source, st, p}, nil
}

func dynamicTerminalScopeV1(j DynamicStrategyJournalV1, v verifiedCurrentDynamicRootTerminalV1, t verifiedDynamicWorkerTerminalV1, now time.Time) (DynamicTerminalScopeV1, error) {
	var z DynamicTerminalScopeV1
	r, ok := dynamicWorker(j)
	if !ok || r != v.worker || j.TerminalClosure != nil || !dynamicStopIntent(j) || r.HeldSHA256 != "" || r.TerminalSHA256 != "" || !validDigest(r.DrainSHA256) || j.ID != v.root || j.ID != t.root || j.Revision != v.revision || j.Revision != t.revision || !validDigest(v.proofSHA) || !validDigest(t.proofSHA) || t.rootProofSHA != v.proofSHA || min(v.expiryUnix, t.expiryUnix, r.ClaimExpiresUnix) <= now.Unix() {
		return z, ErrConflict
	}
	h := v.current
	if !identifier(h.CurrentCheckpointRef) || !validDigest(h.CurrentSourceSHA256) || !validDigest(h.CurrentBookSHA256) || h.CurrentSourceSequence < 1 || h.CurrentBookSequence < 1 {
		return z, ErrConflict
	}
	return DynamicTerminalScopeV1{j.BotID, j.Owner, j.SpecSHA, j.ID, j.ReleaseRef, j.ReleaseEpoch, j.Symbol, j.Revision, r.WorkerID, r.Generation, r.WorkerLeaseSHA256, r.WriterID, r.WriterGeneration, r.WriterLeaseSHA256, h.CurrentCheckpointRef, h.CurrentSourceSequence, h.CurrentBookSequence, h.CurrentSourceSHA256, h.CurrentBookSHA256, v.proofSHA, t.proofSHA}, nil
}

func verifyPriorScopeRowsV1(x DynamicPriorScopeReadV1, kind, ref, hash string, s DynamicTerminalScopeV1) bool {
	if x.Kind != kind || x.CatalogRef != ref || x.CatalogSHA256 != hash || !identifier(x.SnapshotRef) || !validDigest(x.CompleteReadSHA256) || !x.Complete || x.Entries == nil || x.EntryCount != len(x.Entries) || len(x.Entries) > 1024 || x.UnknownCount != 0 || x.OpenOrders != 0 || x.UnconsumedGrants != 0 || x.PendingMutations != 0 {
		return false
	}
	seen := map[string]bool{}
	for _, o := range x.Entries {
		if !identifier(o.Symbol) || !validDigest(o.PriorSpecSHA256) || !identifier(o.ObligationRef) || !validDigest(o.OriginalEvidenceSHA256) || !validDigest(o.DispositionEvidenceSHA256) {
			return false
		}
		// LEGACY is a fixed domain marker, not a guessed native release epoch.
		if kind == "LEGACY_ALL_FUTURES" {
			if o.ReleaseRef != "LEGACY" || o.ReleaseEpoch != 0 {
				return false
			}
		} else if !identifier(o.ReleaseRef) || o.ReleaseRef == "LEGACY" || o.ReleaseEpoch < 1 {
			return false
		}
		if kind == "NATIVE_OTHER_FUTURES_SCOPES" && o.ReleaseRef == s.ReleaseRef && o.ReleaseEpoch == s.ReleaseEpoch && o.Symbol == s.Symbol {
			return false
		}
		k := digest([]any{o.ReleaseRef, o.ReleaseEpoch, o.Symbol, o.PriorSpecSHA256, o.ObligationRef, o.Kind})
		if seen[k] {
			return false
		}
		seen[k] = true
		switch o.Kind {
		case "ORDER":
			if o.State != "FILLED" && o.State != "CANCELED" && o.State != "REJECTED_TERMINAL" {
				return false
			}
		case "GRANT":
			if o.State != "CONSUMED_AND_RECONCILED" && o.State != "REVOKED_AND_FENCED" {
				return false
			}
		case "FINANCIAL_OBLIGATION":
			if o.State != "SETTLED" && o.State != "RETAINED_IN_APPROVED_CUSTODY_NO_PENDING_MUTATION" {
				return false
			}
		default:
			return false
		}
	}
	return true
}
func verifyPhysicalWorkerRowsV1(x DynamicPhysicalWorkerFenceV1, j DynamicStrategyJournalV1, s DynamicTerminalScopeV1) bool {
	if !x.Complete || x.ActiveWorkers != 0 || x.UnknownWorkers != 0 || x.FencedThrough != s.WorkerGeneration || x.Workers == nil || x.WorkerCount != len(x.Workers) || len(x.Workers) > 1024 || len(x.Workers) < len(j.WorkerRuns) || !validDigest(x.CompleteReadSHA256) {
		return false
	}
	seen := map[string]bool{}
	known := map[string]bool{}
	for _, w := range x.Workers {
		if !validDigest(w.RootSHA256) || !identifier(w.WorkerID) || w.Generation < 1 || !validDigest(w.LeaseSHA256) || !validDigest(w.ActualProcessIdentitySHA256) || !validDigest(w.ActualTerminalFenceSHA256) {
			return false
		}
		id := digest([]any{w.RootSHA256, w.WorkerID, w.Generation, w.LeaseSHA256})
		if seen[id] {
			return false
		}
		seen[id] = true
		if w.RootSHA256 == j.ID {
			if w.Generation > int64(len(j.WorkerRuns)) {
				return false
			}
			r := j.WorkerRuns[w.Generation-1]
			if r.WorkerID != w.WorkerID || r.WorkerLeaseSHA256 != w.LeaseSHA256 || r.Generation != w.Generation {
				return false
			}
			// The current dispatch generation must be positively stopped
			// and effect-fenced. Its control-only CAS may still execute.
			// Earlier physical workers must be actually terminated.
			if w.Generation == s.WorkerGeneration {
				if w.State != "DISPATCH_STOPPED_AND_EFFECT_FENCED" {
					return false
				}
			} else if w.State != "TERMINATED_AND_EFFECT_FENCED" {
				return false
			}
			known[id] = true
		} else if w.State != "TERMINATED_AND_EFFECT_FENCED" {
			return false
		}
	}
	return len(known) == len(j.WorkerRuns)
}

// Hash-only historical terminal evidence. It is not a live lease, an
// instruction to erase history/positions, or a reusable authority token.
type DynamicTerminalClosureRecordV1 struct {
	BeforeRevision       int64  `json:"beforeRevision"`
	CurrentRootSHA256    string `json:"currentRootSha256"`
	WorkerTerminalSHA256 string `json:"workerTerminalSha256"`
	PriorInventorySHA256 string `json:"priorInventorySha256"`
	PhysicalFenceSHA256  string `json:"physicalFenceSha256"`
	InventoryNonceSHA256 string `json:"inventoryNonceSha256"`
	FenceNonceSHA256     string `json:"fenceNonceSha256"`
	ExpiresUnix          int64  `json:"expiresUnix"`
	CompletedUnix        int64  `json:"completedUnix"`
}
type DynamicTerminalClosureTransitionV1 struct {
	scope  DynamicTerminalScopeV1
	record DynamicTerminalClosureRecordV1
}

func closureDigestV1(root string, r DynamicTerminalClosureRecordV1) string {
	return digest([]any{"bitdx-dynamic-complete-terminal-v1", root, r})
}
func (r DynamicTerminalClosureRecordV1) valid() bool {
	return r.BeforeRevision > 0 && validDigest(r.CurrentRootSHA256) && validDigest(r.WorkerTerminalSHA256) && validDigest(r.PriorInventorySHA256) && validDigest(r.PhysicalFenceSHA256) && validDigest(r.InventoryNonceSHA256) && validDigest(r.FenceNonceSHA256) && r.InventoryNonceSHA256 != r.FenceNonceSHA256 && r.CompletedUnix > 0 && r.ExpiresUnix > r.CompletedUnix
}
func (a *ProtectedDynamicTerminalClosureV1) verify(j DynamicStrategyJournalV1, v verifiedCurrentDynamicRootTerminalV1, t verifiedDynamicWorkerTerminalV1, in DynamicPriorClosureInputsV1, now time.Time) (DynamicTerminalClosureTransitionV1, error) {
	var z DynamicTerminalClosureTransitionV1
	if a == nil || len(a.pins.Inventory.Key) != 32 || len(a.pins.PhysicalFence.Key) != 32 || len(in.Inventory) == 0 || len(in.Inventory) > 2<<20 || len(in.Fence) == 0 || len(in.Fence) > 1<<20 || len(in.InventorySignature) != 64 || len(in.FenceSignature) != 64 {
		return z, ErrConflict
	}
	s, e := dynamicTerminalScopeV1(j, v, t, now)
	if e != nil {
		return z, e
	}
	raw, is, fraw, fs := bytes.Clone(in.Inventory), bytes.Clone(in.InventorySignature), bytes.Clone(in.Fence), bytes.Clone(in.FenceSignature)
	var i DynamicPriorInventoryV1
	var f DynamicPhysicalWorkerFenceV1
	p := a.pins
	if !canonicalNativeRequest(raw, 2<<20, &i) || !ed25519.Verify(p.Inventory.Key, append([]byte(DynamicPriorInventoryDomainV1), raw...), is) || i.Version != 1 || i.Role != DynamicPriorInventoryRoleV1 || i.SignerRef != p.Inventory.Ref || i.ApprovalRef != p.ApprovalRef || !identifier(i.Nonce) || i.Scope != s || i.ObservedUnix < 1 || i.ObservedUnix > now.Unix() || i.ExpiresUnix <= now.Unix() ||
		!verifyPriorScopeRowsV1(i.Native, "NATIVE_OTHER_FUTURES_SCOPES", p.NativeCatalogRef, p.NativeCatalogSHA256, s) || !verifyPriorScopeRowsV1(i.Legacy, "LEGACY_ALL_FUTURES", p.LegacyCatalogRef, p.LegacyCatalogSHA256, s) {
		return z, ErrUnknown
	}
	switch i.Method {
	case "FRESH_ROOT_INCEPTION":
		if !validDigest(p.BirthReceiptSHA256) || i.BirthReceiptSHA256 != p.BirthReceiptSHA256 || i.Native.EntryCount != 0 || i.Legacy.EntryCount != 0 {
			return z, ErrConflict
		}
	case "RECONCILED_PRIOR_SCOPE":
		if i.BirthReceiptSHA256 != "" {
			return z, ErrConflict
		}
	default:
		return z, ErrConflict
	}
	ih := digest([]any{"bitdx-prior-scope-inventory-evidence-v1", shaBytes(raw), shaBytes(is)})
	if !canonicalNativeRequest(fraw, 1<<20, &f) || !ed25519.Verify(p.PhysicalFence.Key, append([]byte(DynamicPhysicalFenceDomainV1), fraw...), fs) || f.Version != 1 || f.Role != DynamicPhysicalFenceRoleV1 || f.SignerRef != p.PhysicalFence.Ref || f.ApprovalRef != p.ApprovalRef || !identifier(f.Nonce) || f.Scope != s || f.InventoryProofSHA256 != ih || f.RegistryRef != p.WorkerRegistryRef || f.RegistrySHA256 != p.WorkerRegistrySHA256 || f.ObservedUnix < i.ObservedUnix || f.ObservedUnix > now.Unix() || f.ExpiresUnix <= now.Unix() || !verifyPhysicalWorkerRowsV1(f, j, s) {
		return z, ErrUnknown
	}
	expiry := min(v.expiryUnix, t.expiryUnix, i.ExpiresUnix, f.ExpiresUnix)
	if expiry <= now.Unix() {
		return z, ErrUnknown
	}
	return DynamicTerminalClosureTransitionV1{s, DynamicTerminalClosureRecordV1{BeforeRevision: j.Revision, CurrentRootSHA256: v.proofSHA, WorkerTerminalSHA256: t.proofSHA, PriorInventorySHA256: ih, PhysicalFenceSHA256: digest([]any{"bitdx-physical-worker-fence-evidence-v1", shaBytes(fraw), shaBytes(fs)}), InventoryNonceSHA256: digest([]any{p.Inventory.Ref, i.Nonce}), FenceNonceSHA256: digest([]any{p.PhysicalFence.Ref, f.Nonce}), ExpiresUnix: expiry}}, nil
}

func ApplyDynamicTerminalClosureV1(b *models.Bot, j DynamicStrategyJournalV1, scope DynamicStoreScopeV1, t DynamicTerminalClosureTransitionV1, now time.Time) (DynamicStrategyJournalV1, error) {
	var z DynamicStrategyJournalV1
	r, ok := dynamicWorker(j)
	s := t.scope
	p := t.record
	if b == nil || b.Status != models.StatusError || j.Validate(b) != nil || j.TerminalClosure != nil || !scope.MatchesWorker(j) || !ok || !dynamicStopIntent(j) || r.HeldSHA256 != "" || r.TerminalSHA256 != "" || r.ClaimExpiresUnix <= now.Unix() || !validDigest(r.DrainSHA256) ||
		s.BotID != j.BotID || s.OwnerID != j.Owner || s.SpecSHA256 != j.SpecSHA || s.RootSHA256 != j.ID || s.ReleaseRef != j.ReleaseRef || s.ReleaseEpoch != j.ReleaseEpoch || s.Symbol != j.Symbol || s.Revision != j.Revision || s.WorkerID != r.WorkerID || s.WorkerGeneration != r.Generation || s.WorkerLeaseSHA256 != r.WorkerLeaseSHA256 || s.WriterID != r.WriterID || s.WriterGeneration != r.WriterGeneration || s.WriterLeaseSHA256 != r.WriterLeaseSHA256 ||
		p.BeforeRevision != j.Revision || p.CompletedUnix != 0 || p.ExpiresUnix <= now.Unix() || p.ExpiresUnix > r.ClaimExpiresUnix || p.CurrentRootSHA256 != s.CurrentRootProofSHA256 || p.WorkerTerminalSHA256 != s.WorkerTerminalProofSHA256 {
		return z, ErrConflict
	}
	p.CompletedUnix = now.Unix()
	if !p.valid() {
		return z, ErrConflict
	}
	n := j
	n.WorkerRuns = append([]ModeWorkerRunV1(nil), j.WorkerRuns...)
	r.TerminalSHA256 = closureDigestV1(j.ID, p)
	n.WorkerRuns[len(n.WorkerRuns)-1] = r
	n.TerminalClosure = &p
	n.Revision++
	if n.Validate(b) != nil {
		return z, ErrConflict
	}
	return n, nil
}

// This is an executable source-only fully gated CAS. It does not call a
// generic legacy API, issue authority, drain processes, settle balances,
// or cause deletion. External producers are required before construction.
func (a *ProtectedDynamicTerminalClosureV1) Complete(ctx context.Context, j DynamicStrategyJournalV1, r ModeWorkerRunV1, m verifiedStrategyMarketV1) (DynamicStrategyJournalV1, error) {
	var z DynamicStrategyJournalV1
	if a == nil || a.root == nil || ctx == nil || ctx.Err() != nil {
		return z, ErrConflict
	}
	v, e := a.root.observe(ctx, j, r, m)
	if e != nil {
		return z, e
	}
	t, e := a.root.observeWorkerTerminal(ctx, j, v)
	if e != nil {
		return z, e
	}
	s, e := dynamicTerminalScopeV1(j, v, t, time.Now().UTC())
	if e != nil {
		return z, e
	}
	p := a.pins
	expiry := min(v.expiryUnix, t.expiryUnix)
	bounded, cancel := context.WithDeadline(ctx, time.Unix(expiry, 0))
	defer cancel()
	q := DynamicPriorClosureRequestV1{s, p.ApprovalRef, p.NativeCatalogRef, p.LegacyCatalogRef, p.WorkerRegistryRef, p.NativeCatalogSHA256, p.LegacyCatalogSHA256, p.WorkerRegistrySHA256, p.BirthReceiptSHA256, expiry}
	in, e := a.source.ObservePriorScopeAndPhysicalFence(bounded, q)
	if e != nil || bounded.Err() != nil {
		return z, ErrUnknown
	}
	latest, e := a.root.stock.store.ReadDynamicV1(bounded)
	if e != nil || latest.ID != j.ID || latest.Revision != j.Revision || bounded.Err() != nil {
		return z, ErrUnknown
	}
	transition, e := a.verify(latest, v, t, in, time.Now().UTC())
	if e != nil {
		return z, e
	}
	final, stop := context.WithDeadline(bounded, time.Unix(transition.record.ExpiresUnix, 0))
	defer stop()
	if final.Err() != nil {
		return z, ErrUnknown
	}
	next, e := a.store.CompleteDynamicTerminalV1(final, j.Revision, transition)
	if e != nil || next.ID != j.ID || next.Revision != j.Revision+1 || next.TerminalClosure == nil {
		return z, ErrUnknown
	}
	got := *next.TerminalClosure
	expected := transition.record
	expected.CompletedUnix = got.CompletedUnix
	if got != expected || !got.valid() {
		return z, ErrUnknown
	}
	end, ok := dynamicWorker(next)
	if !ok || end.TerminalSHA256 != closureDigestV1(next.ID, got) {
		return z, ErrUnknown
	}
	return next, nil
}
