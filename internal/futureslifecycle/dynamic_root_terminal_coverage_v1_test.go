package futureslifecycle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	w "github.com/dex/bots/internal/futuresv2wire"
)

// Synthetic contract fixture only. It constructs no actual native root
// inventory, signs only fixture worker permits, and never activates status.
func TestDynamicRootTerminalRequestAndWorkerFenceV1(t *testing.T) {
	b, j, r, m := dynamicFixtureV1(t, "futures_grid", map[string]string{"marginMode": "ISOLATED", "lowerPrice": "90", "upperPrice": "110", "grids": "2", "leverage": "5"})
	candidate, e := planDynamicCandidateV1(j, r, m, VerifiedGridTerminalV1{})
	if e != nil {
		t.Fatal(e)
	}
	j, e = ApplyDynamicCandidateV1(b, j, candidate, time.UnixMilli(105100))
	if e != nil {
		t.Fatal(e)
	}
	j = completeDynamicFixtureV1(t, b, j, 106000)
	for k := range j.Cycles[0].Child.Entries {
		q := &j.Cycles[0].Child.Entries[k]
		q.NativePlanSHA = modeHash(string(rune('a' + k)))
		q.NativeOutcomeSHA = modeHash(string(rune('c' + k)))
		q.OpeningDirectSHA = q.NativeOutcomeSHA
	}
	r.DrainSHA256 = modeHash("f")
	j.WorkerRuns[0] = r
	j.Revision++
	now := time.Unix(107, 0)
	scope := DynamicStoreScopeV1{BotID: j.BotID, Owner: j.Owner, RootID: j.ID, WorkerID: r.WorkerID, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WorkerGeneration: r.Generation}
	m.m.BotID, m.m.OwnerID, m.m.SpecSHA256, m.m.DynamicID = j.BotID, j.Owner, j.SpecSHA, j.ID
	m.m.WorkerID, m.m.WorkerGeneration, m.m.WorkerLeaseSHA256 = r.WorkerID, r.Generation, r.WorkerLeaseSHA256
	m.m.ReleaseRef, m.m.ReleaseEpoch, m.m.Symbol = j.ReleaseRef, j.ReleaseEpoch, j.Symbol
	m.m.WriterID, m.m.WriterGeneration, m.m.WriterLeaseSHA256 = r.WriterID, r.WriterGeneration, r.WriterLeaseSHA256
	m.m.CheckpointRef = "fixture-checkpoint"
	m.m.SourceSHA256 = modeHash("a")
	m.m.BookSHA256 = modeHash("b")
	m.m.SourceSequence = 4
	m.m.BookSequence = 3
	q, local, e := dynamicStockRootTerminalRequestV1(j, scope, r, m, now)
	if e != nil || len(q.Expected) != 2 || len(q.Batches) != 1 || len(local[0]) != 2 || q.Expected[0].OriginalOutcomeSHA256 != j.Cycles[0].Child.Entries[0].NativeOutcomeSHA {
		t.Fatal("complete exact local roster request", e)
	}
	clone := cloneDynamicRootRequestV1(q)
	clone.Expected[0].OrderID = "changed"
	clone.Batches[0].Entries[0].Entry.OrderID = "changed"
	if clone.Expected[0] == q.Expected[0] || clone.Batches[0].Entries[0] == q.Batches[0].Entries[0] {
		t.Fatal("provider may mutate local expected roster")
	}
	s := w.BotRootTerminalScopeV1{ReaderApprovalRef: "fixture-root", BotID: j.BotID, OwnerID: j.Owner, BotSpecSHA256: j.SpecSHA, RootSHA256: j.ID, RootRosterSHA256: modeHash("d"), ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, LeaseSHA256: r.WriterLeaseSHA256}
	d := DynamicStockRootTerminalAdmissionDigestV1(q, s)
	s.ReaderApprovalRef = "other"
	if d == DynamicStockRootTerminalAdmissionDigestV1(q, s) || d == DynamicStockRootTerminalAdmissionDigestV1(clone, s) {
		t.Fatal("root approval not bound")
	}
	workerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, 32))
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{32}, 32))
	verifier, e := NewWorkerPermitVerifierV1("fixture-worker-issuer", WorkerPermitRoleV1, workerKey.Public().(ed25519.PublicKey))
	if e != nil {
		t.Fatal(e)
	}
	a := &ProtectedDynamicRootTerminalV1{stock: &ProtectedDynamicStockProviderV1{native: &NativeBotCoordinatorV3{cfg: NativeBotV3Config{Enabled: true, CheckpointSigner: cpKey.Public().(ed25519.PublicKey)}}, rosterWorker: verifier}}
	cp := nativeCheckpointV3{Version: 3, CheckpointRef: m.m.CheckpointRef, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, Symbol: j.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, SourceSequence: m.m.SourceSequence, BookSequence: m.m.BookSequence, SourceSHA256: m.m.SourceSHA256, BookSHA256: m.m.BookSHA256, ObservedUnix: 100, ExpiresUnix: 119}
	cpr, _ := json.Marshal(cp)
	cps := ed25519.Sign(cpKey, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), cpr...))
	// Same-package synthetic opaque root marker merely exercises subsequent
	// independent permit verification, not native root inventory verification.
	v := verifiedCurrentDynamicRootTerminalV1{root: j.ID, proofSHA: modeHash("e"), revision: j.Revision, expiryUnix: 112, worker: r, current: w.OwnerModeRecoveryPinV3{CurrentCheckpointRef: cp.CheckpointRef, CurrentSourceSequence: cp.SourceSequence, CurrentBookSequence: cp.BookSequence, CurrentSourceSHA256: cp.SourceSHA256, CurrentBookSHA256: cp.BookSHA256}}
	p := WorkerPermitV1{Version: 1, Phase: "TERMINAL", IssuerRole: WorkerPermitRoleV1, SignerRef: verifier.signerRef, PermitRef: "fixture-terminal", BotID: j.BotID, OwnerID: j.Owner, SpecSHA256: j.SpecSHA, BotPlanID: j.ID, Symbol: j.Symbol, ReleaseRef: j.ReleaseRef, ReleaseEpoch: j.ReleaseEpoch, WorkerID: r.WorkerID, WorkerGeneration: r.Generation, FencedThrough: r.Generation - 1, WorkerLeaseSHA256: r.WorkerLeaseSHA256, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, WriterLeaseSHA256: r.WriterLeaseSHA256, CurrentCheckpointRef: cp.CheckpointRef, CurrentSourceSequence: cp.SourceSequence, CurrentBookSequence: cp.BookSequence, CurrentSourceSHA256: cp.SourceSHA256, CurrentBookSHA256: cp.BookSHA256, EvidenceSHA256: v.proofSHA, IssuedUnix: 106, ExpiresUnix: 111}
	mk := func(p WorkerPermitV1) WorkerPermitInputV1 {
		raw, _ := json.Marshal(p)
		return WorkerPermitInputV1{raw, ed25519.Sign(workerKey, append([]byte(WorkerPermitDomainV1), raw...)), cpr, cps}
	}
	in := mk(p)
	terminal, e := a.verifyWorkerTerminal(j, v, in, now)
	if e != nil || terminal.root != j.ID || terminal.expiryUnix != 111 || !validDigest(terminal.proofSHA) {
		t.Fatal("separate verified worker terminal permit", e)
	}
	for name, mut := range map[string]func(*WorkerPermitV1){"wrong-aggregate": func(x *WorkerPermitV1) { x.EvidenceSHA256 = modeHash("d") }, "wrong-phase": func(x *WorkerPermitV1) { x.Phase = "READBACK" }, "wrong-worker": func(x *WorkerPermitV1) { x.WorkerID = "other" }, "wrong-head": func(x *WorkerPermitV1) { x.CurrentBookSequence++ }, "expired": func(x *WorkerPermitV1) { x.ExpiresUnix = 107 }} {
		t.Run(name, func(t *testing.T) {
			x := p
			mut(&x)
			if _, e := a.verifyWorkerTerminal(j, v, mk(x), now); e == nil {
				t.Fatal("unbound worker permit accepted")
			}
		})
	}
	if _, e := a.verifyWorkerTerminal(j, v, WorkerPermitInputV1{}, now); e == nil {
		t.Fatal("missing worker permit accepted")
	}
	if _, e := a.verifyWorkerTerminal(j, verifiedCurrentDynamicRootTerminalV1{}, in, now); e == nil {
		t.Fatal("missing root proof accepted")
	}
	later := j
	later.Revision++
	if _, e := a.verifyWorkerTerminal(later, v, in, now); e == nil {
		t.Fatal("stale durable revision accepted")
	}
	if _, e := a.verifyWorkerTerminal(j, v, in, time.Unix(112, 0)); e == nil {
		t.Fatal("expired current evidence accepted")
	}
}
