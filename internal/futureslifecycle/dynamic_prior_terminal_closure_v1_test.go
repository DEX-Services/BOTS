package futureslifecycle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
	"github.com/dex/bots/internal/models"
)

func TestDynamicPriorScopeAndPhysicalTerminalCASV1(t *testing.T) {
	b, j, r, m := dynamicFixtureV1(t, "futures_grid", map[string]string{"marginMode": "ISOLATED", "lowerPrice": "90", "upperPrice": "110", "grids": "2", "leverage": "5"})
	c, e := planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{})
	if e != nil {
		t.Fatal(e)
	}
	j, e = ApplyDynamicCandidateV1(b, j, c, time.UnixMilli(105100))
	if e != nil {
		t.Fatal(e)
	}
	j = completeDynamicFixtureV1(t, b, j, 106000)
	r.DrainSHA256 = modeHash("f")
	j.WorkerRuns[0] = r
	j.Revision++
	b.Status = models.StatusError
	if j.Validate(b) != nil {
		t.Fatal("baseline journal")
	}
	now := time.Unix(107, 0)
	scope := DynamicStoreScopeV1{BotID: j.BotID, Owner: j.Owner, RootID: j.ID, WorkerID: r.WorkerID, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WorkerGeneration: r.Generation}
	// Synthetic opaque prior-stage markers, not native evidence or a live worker.
	v := verifiedCurrentDynamicRootTerminalV1{root: j.ID, revision: j.Revision, proofSHA: modeHash("a"), expiryUnix: 115, worker: r, current: w.OwnerModeRecoveryPinV3{CurrentCheckpointRef: "fixture-head", CurrentSourceSHA256: modeHash("a"), CurrentBookSHA256: modeHash("b"), CurrentSourceSequence: 9, CurrentBookSequence: 7}}
	wt := verifiedDynamicWorkerTerminalV1{root: j.ID, revision: j.Revision, proofSHA: modeHash("b"), rootProofSHA: v.proofSHA, expiryUnix: 114}
	s, e := dynamicTerminalScopeV1(j, v, wt, now)
	if e != nil {
		t.Fatal(e)
	}
	ik := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{41}, 32))
	fk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, 32))
	p := DynamicPriorClosurePinsV1{Inventory: DynamicStockSignerPinV1{"fixture-inventory", ik.Public().(ed25519.PublicKey)}, PhysicalFence: DynamicStockSignerPinV1{"fixture-fence", fk.Public().(ed25519.PublicKey)}, InventoryRole: DynamicPriorInventoryRoleV1, FenceRole: DynamicPhysicalFenceRoleV1, ApprovalRef: "fixture-approval", NativeCatalogRef: "fixture-native", LegacyCatalogRef: "fixture-legacy", WorkerRegistryRef: "fixture-workers", NativeCatalogSHA256: modeHash("c"), LegacyCatalogSHA256: modeHash("d"), WorkerRegistrySHA256: modeHash("e")}
	a := &ProtectedDynamicTerminalClosureV1{pins: p}
	inv := DynamicPriorInventoryV1{Version: 1, Role: DynamicPriorInventoryRoleV1, SignerRef: p.Inventory.Ref, ApprovalRef: p.ApprovalRef, Nonce: "fixture-observation", Scope: s, Method: "RECONCILED_PRIOR_SCOPE", ObservedUnix: 106, ExpiresUnix: 113,
		Native: DynamicPriorScopeReadV1{Kind: "NATIVE_OTHER_FUTURES_SCOPES", CatalogRef: p.NativeCatalogRef, CatalogSHA256: p.NativeCatalogSHA256, SnapshotRef: "fixture-native-read", CompleteReadSHA256: modeHash("f"), Complete: true, EntryCount: 1, Entries: []DynamicPriorOrderEvidenceV1{{ReleaseRef: "older", ReleaseEpoch: 1, Symbol: "ETH-BI2XUSD", PriorSpecSHA256: modeHash("a"), ObligationRef: "fixture-old-order", Kind: "ORDER", State: "CANCELED", OriginalEvidenceSHA256: modeHash("b"), DispositionEvidenceSHA256: modeHash("c")}}},
		Legacy: DynamicPriorScopeReadV1{Kind: "LEGACY_ALL_FUTURES", CatalogRef: p.LegacyCatalogRef, CatalogSHA256: p.LegacyCatalogSHA256, SnapshotRef: "fixture-legacy-read", CompleteReadSHA256: modeHash("d"), Complete: true, EntryCount: 1, Entries: []DynamicPriorOrderEvidenceV1{{ReleaseRef: "LEGACY", ReleaseEpoch: 0, Symbol: "BTC-BI2XUSD", PriorSpecSHA256: modeHash("a"), ObligationRef: "fixture-legacy-position", Kind: "FINANCIAL_OBLIGATION", State: "RETAINED_IN_APPROVED_CUSTODY_NO_PENDING_MUTATION", OriginalEvidenceSHA256: modeHash("b"), DispositionEvidenceSHA256: modeHash("c")}}}}
	fence := DynamicPhysicalWorkerFenceV1{Version: 1, Role: DynamicPhysicalFenceRoleV1, SignerRef: p.PhysicalFence.Ref, ApprovalRef: p.ApprovalRef, Nonce: "fixture-fence-nonce", Scope: s, RegistryRef: p.WorkerRegistryRef, RegistrySHA256: p.WorkerRegistrySHA256, CompleteReadSHA256: modeHash("f"), Complete: true, FencedThrough: r.Generation, WorkerCount: 1, Workers: []DynamicPhysicalWorkerEvidenceV1{{j.ID, r.WorkerID, r.Generation, r.WorkerLeaseSHA256, modeHash("d"), modeHash("e"), "DISPATCH_STOPPED_AND_EFFECT_FENCED"}}, ObservedUnix: 107, ExpiresUnix: 112}
	mk := func(i DynamicPriorInventoryV1, f DynamicPhysicalWorkerFenceV1) DynamicPriorClosureInputsV1 {
		raw, _ := json.Marshal(i)
		is := ed25519.Sign(ik, append([]byte(DynamicPriorInventoryDomainV1), raw...))
		f.InventoryProofSHA256 = digest([]any{"bitdx-prior-scope-inventory-evidence-v1", shaBytes(raw), shaBytes(is)})
		fr, _ := json.Marshal(f)
		fs := ed25519.Sign(fk, append([]byte(DynamicPhysicalFenceDomainV1), fr...))
		return DynamicPriorClosureInputsV1{raw, is, fr, fs}
	}
	valid := mk(inv, fence)
	tr, e := a.verify(j, v, wt, valid, now)
	if e != nil || tr.record.ExpiresUnix != 112 {
		t.Fatal("independent complete inventory and physical worker fence", e)
	}
	next, e := ApplyDynamicTerminalClosureV1(b, j, scope, tr, now)
	if e != nil || next.TerminalClosure == nil || next.Revision != j.Revision+1 || next.Validate(b) != nil || next.WorkerRuns[0].TerminalSHA256 == "" || len(next.Cycles) != len(j.Cycles) {
		t.Fatal("exact final closure CAS", e)
	}
	if _, e := ApplyDynamicTerminalClosureV1(b, next, scope, tr, now); e == nil {
		t.Fatal("terminal replay mutated")
	}
	if _, e := ApplyDynamicTerminalClosureV1(b, j, scope, tr, time.Unix(112, 0)); e == nil {
		t.Fatal("expired final CAS")
	}
	if _, e := ApplyDynamicWorkerTransitionV1(b, next, scope, DynamicWorkerTransitionV1{phase: "HOLD", holdRun: next.WorkerRuns[0]}, now); e == nil {
		t.Fatal("terminal root mutable")
	}
	if _, e := ApplyDynamicTerminalClosureV1(b, j, scope, DynamicTerminalClosureTransitionV1{}, now); e == nil {
		t.Fatal("missing authority")
	}
	if _, e := a.verify(j, v, wt, DynamicPriorClosureInputsV1{}, now); e == nil {
		t.Fatal("absence promoted")
	}
	for name, mut := range map[string]func(*DynamicPriorInventoryV1){"unknown": func(x *DynamicPriorInventoryV1) { x.Native.UnknownCount = 1 }, "omission": func(x *DynamicPriorInventoryV1) { x.Native.EntryCount++ }, "open": func(x *DynamicPriorInventoryV1) { x.Legacy.OpenOrders = 1 }, "pending": func(x *DynamicPriorInventoryV1) { x.Native.PendingMutations = 1 }, "unconsumed": func(x *DynamicPriorInventoryV1) { x.Native.UnconsumedGrants = 1 }, "wrong-root": func(x *DynamicPriorInventoryV1) { x.Scope.RootSHA256 = modeHash("f") }, "wrong-catalog": func(x *DynamicPriorInventoryV1) { x.Legacy.CatalogSHA256 = modeHash("a") }, "false-fresh": func(x *DynamicPriorInventoryV1) {
		x.Method = "FRESH_ROOT_INCEPTION"
		x.Native.EntryCount = 0
		x.Native.Entries = []DynamicPriorOrderEvidenceV1{}
		x.Legacy.EntryCount = 0
		x.Legacy.Entries = []DynamicPriorOrderEvidenceV1{}
	}} {
		t.Run(name, func(t *testing.T) {
			q := inv
			mut(&q)
			if _, e := a.verify(j, v, wt, mk(q, fence), now); e == nil {
				t.Fatal("incomplete inventory accepted")
			}
		})
	}
	for name, mut := range map[string]func(*DynamicPhysicalWorkerFenceV1){"unknown-worker": func(x *DynamicPhysicalWorkerFenceV1) { x.UnknownWorkers = 1 }, "active-worker": func(x *DynamicPhysicalWorkerFenceV1) { x.ActiveWorkers = 1 }, "missing-worker": func(x *DynamicPhysicalWorkerFenceV1) {
		x.WorkerCount = 0
		x.Workers = []DynamicPhysicalWorkerEvidenceV1{}
	}, "wrong-head": func(x *DynamicPhysicalWorkerFenceV1) { x.Scope.BookSequence++ }, "wrong-registry": func(x *DynamicPhysicalWorkerFenceV1) { x.RegistrySHA256 = modeHash("a") }, "stale": func(x *DynamicPhysicalWorkerFenceV1) { x.ExpiresUnix = 107 }} {
		t.Run(name, func(t *testing.T) {
			q := fence
			mut(&q)
			if _, e := a.verify(j, v, wt, mk(inv, q), now); e == nil {
				t.Fatal("unproved physical fence accepted")
			}
		})
	}
	forged := valid
	forged.FenceSignature = bytes.Clone(valid.FenceSignature)
	forged.FenceSignature[0] ^= 1
	if _, e := a.verify(j, v, wt, forged, now); e == nil {
		t.Fatal("forged physical fence")
	}
	other := wt
	other.rootProofSHA = modeHash("f")
	if _, e := a.verify(j, v, other, valid, now); e == nil {
		t.Fatal("worker proof from different root aggregate")
	}
	// Fresh inception requires an independently configured positive birth
	// receipt AND both signed actual exhaustive inventories, not emptiness
	// of the current local journal.
	fresh := inv
	fresh.Method = "FRESH_ROOT_INCEPTION"
	fresh.BirthReceiptSHA256 = modeHash("f")
	fresh.Native.EntryCount = 0
	fresh.Native.Entries = []DynamicPriorOrderEvidenceV1{}
	fresh.Legacy.EntryCount = 0
	fresh.Legacy.Entries = []DynamicPriorOrderEvidenceV1{}
	a.pins.BirthReceiptSHA256 = fresh.BirthReceiptSHA256
	if _, e := a.verify(j, v, wt, mk(fresh, fence), now); e != nil {
		t.Fatal("independently pinned inception with actual signed exhaustive reads", e)
	}
	// A current control-only dispatch stop is not a claim that its process
	// has physically terminated; the former is the exact allowed state.
	badFence := fence
	badFence.Workers = append([]DynamicPhysicalWorkerEvidenceV1(nil), fence.Workers...)
	badFence.Workers[0].State = "TERMINATED_AND_EFFECT_FENCED"
	if _, e := a.verify(j, v, wt, mk(inv, badFence), now); e == nil {
		t.Fatal("wrong current worker disposition")
	}
}
