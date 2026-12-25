package futuresv2wire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestBotMakerRosterOriginalProofReaderV1(t *testing.T) {
	f := newRecoveryFixtureV3(t, "post-only")
	h, _, _, _ := f.sealed(t, nil)
	plan, e := DecodeOwnerModePlanV3(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, 32))
	rosterKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{92}, 32))
	otherKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{93}, 32))
	h.CheckpointSignerSHA256 = ownerModeDigestV3(cpKey.Public().(ed25519.PublicKey))
	scope := BotMakerRosterScopeV1{ReaderApprovalRef: "roster-approval", BotID: "bot", OwnerID: plan.Intent.OwnerID, BotSpecSHA256: modeFixtureHashV3("a"), RootSHA256: modeFixtureHashV3("a"), RosterSHA256: modeFixtureHashV3("b"), ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, LeaseSHA256: h.LeaseSHA256}
	entry := BotMakerRosterEntryV1{OrderID: plan.Intent.OrderID, ClientID: plan.Intent.ClientID, ChildPlanID: modeFixtureHashV3("a"), CycleBindingSHA256: modeFixtureHashV3("b"), PlanSHA256: ownerModeDigestV3(f.plan), GrantEvidenceSHA256: modeFixtureHashV3("a")}
	pin := BotMakerRosterOriginalProofPinV1{Roster: BotMakerRosterPinV1{Scope: scope, Current: h, CheckpointKey: cpKey.Public().(ed25519.PublicKey), RosterKey: rosterKey.Public().(ed25519.PublicKey), RosterSignerRef: "roster-signer", Orders: []BotMakerRosterExpectedV1{{Entry: entry}}, OtherAuthorityRefs: []string{"other-role"}, OtherAuthorityKeys: []ed25519.PublicKey{otherKey.Public().(ed25519.PublicKey)}}, PlanReaderApprovalRef: "plan-approval", RecoveryReaderApprovalRef: "original-approval"}
	raw := func(x any) json.RawMessage { return recoveryJSONV3(t, x) }
	o := BotMakerOrderReadV1{Scope: raw(entry), State: "OPEN", OrderType: "LIMIT", Side: plan.Intent.Side, PriceRaw: plan.Intent.LimitPriceRaw, MaxPriceRaw: plan.Intent.MaxPriceRaw, Leverage: plan.Intent.Leverage, QtyRaw: plan.Intent.QtyRaw, RemainingRaw: plan.Intent.QtyRaw, OrderVersion: 1, OriginalOutcomeSHA256: f.r.OutcomeSHA256, OriginalTxSHA256: modeFixtureHashV3("c"), OriginalPostSourceSequence: f.r.PostSourceSequence, OriginalPostBookSequence: f.r.PostBookSequence, OriginalPostSourceSHA256: f.r.PostSourceSHA256, OriginalPostBookSHA256: f.r.PostBookSHA256, MakerFills: []json.RawMessage{}, Terminal: json.RawMessage(`{"kind":"NONE"}`)}
	roster := raw(BotMakerRosterReadV1{Version: 1, BotMakerRosterScopeV1: scope, CurrentSourceSequence: h.CurrentSourceSequence, CurrentBookSequence: h.CurrentBookSequence, CurrentSourceSHA256: h.CurrentSourceSHA256, CurrentBookSHA256: h.CurrentBookSHA256, ReadExpiresUnix: 138, Orders: []json.RawMessage{raw(o)}})
	planRaw := raw(botMakerRosterPlanBytesRawV1{Version: 1, PlanReaderApprovalRef: pin.PlanReaderApprovalRef, RosterReaderApprovalRef: scope.ReaderApprovalRef, RosterSHA256: scope.RosterSHA256, RosterReaderSHA256: ownerModeDigestV3(roster), PlanReadExpiresUnix: 136, Plans: []json.RawMessage{raw(botMakerRosterPlanItemRawV1{Kind: "OPEN", PlanSHA256: entry.PlanSHA256, PlanBytes: base64.StdEncoding.EncodeToString(f.plan)})}})
	reader := raw(f.r)
	q := botMakerRosterOriginalReadRawV1{Version: 1, RecoveryReaderApprovalRef: pin.RecoveryReaderApprovalRef, PlanReaderApprovalRef: pin.PlanReaderApprovalRef, RosterReaderApprovalRef: scope.ReaderApprovalRef, RosterSHA256: scope.RosterSHA256, RosterReaderSHA256: ownerModeDigestV3(roster), PlanReaderSHA256: ownerModeDigestV3(planRaw), CurrentCheckpointRef: h.CurrentCheckpointRef, CheckpointSignerRef: h.CheckpointSignerRef, CheckpointSignerSHA256: h.CheckpointSignerSHA256, RecoverySignerRef: h.RecoverySignerRef, RecoverySignerSHA256: ownerModeDigestV3(h.RecoverySigner), ReadExpiresUnix: 130, RosterBytes: base64.StdEncoding.EncodeToString(roster), PlanBytes: base64.StdEncoding.EncodeToString(planRaw), CurrentBookBytes: f.r.PostBookBytes, CurrentSourceBytes: f.r.PostSourceBytes, Originals: []json.RawMessage{raw(botMakerRosterOriginalItemRawV1{Kind: "OPEN", PlanSHA256: entry.PlanSHA256, ReaderBytes: base64.StdEncoding.EncodeToString(reader)})}}
	got, e := DecodeBotMakerRosterOriginalReadV1(raw(q), pin, 110)
	if e != nil || len(got.Originals) != 1 || !bytes.Equal(got.Originals[0].Reader, reader) {
		t.Fatal("complete exact original read", e)
	}
	cp := botConsumptionCheckpointV1{Version: 3, CheckpointRef: h.CurrentCheckpointRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, SourceSequence: h.CurrentSourceSequence, BookSequence: h.CurrentBookSequence, SourceSHA256: h.CurrentSourceSHA256, BookSHA256: h.CurrentBookSHA256, ObservedUnix: 109, ExpiresUnix: h.ExpiresUnix}
	cpRaw := raw(cp)
	cpSig := ed25519.Sign(cpKey, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), cpRaw...))
	if !VerifyBotMakerRosterOriginalCheckpointV1(pin, cpRaw, cpSig, 110) {
		t.Fatal("independent current checkpoint")
	}
	mf, domain, e := PrepareBotMakerRosterOriginalManifestV1(pin, got.Originals[0], 110, 115)
	if e != nil || domain != OwnerModeRecoveryDomainV3 {
		t.Fatal("exact existing opening manifest", e)
	}
	sig := ed25519.Sign(f.key, append([]byte(domain), mf...))
	v, e := VerifyOwnerModeRecoveryV3(h, f.plan, reader, mf, sig, 110)
	if e != nil {
		t.Fatal("existing canonical original verifier", e)
	}
	if _, ok := v.OriginalOutcome(); !ok {
		t.Fatal("original missing")
	}
	in := BotMakerRosterInputsV1{Reader: got.Roster, Checkpoint: cpRaw, CheckpointSignature: cpSig, CurrentBook: got.CurrentBook, CurrentSource: got.CurrentSource, Originals: []BotMakerRosterOriginalV1{{Kind: "OPEN", Plan: f.plan, Reply: AtomicV3SignedObservationReply{Reader: reader, Manifest: mf, Signature: sig}}}}
	if _, e := PrepareBotMakerRosterManifestV1(pin.Roster, in, 110); e != nil {
		t.Fatal("complete existing roster verifier", e)
	}
	for name, mut := range map[string]func(*botMakerRosterOriginalReadRawV1){"omission": func(x *botMakerRosterOriginalReadRawV1) { x.Originals = []json.RawMessage{} }, "duplicate": func(x *botMakerRosterOriginalReadRawV1) { x.Originals = append(x.Originals, x.Originals[0]) }, "wrong-plan-reader": func(x *botMakerRosterOriginalReadRawV1) { x.PlanReaderSHA256 = modeFixtureHashV3("f") }, "wrong-recovery-approval": func(x *botMakerRosterOriginalReadRawV1) { x.RecoveryReaderApprovalRef = "other" }, "wrong-head": func(x *botMakerRosterOriginalReadRawV1) {
		x.CurrentSourceBytes = base64.StdEncoding.EncodeToString([]byte("wrong"))
	}, "expired": func(x *botMakerRosterOriginalReadRawV1) { x.ReadExpiresUnix = 110 }} {
		t.Run(name, func(t *testing.T) {
			x := q
			mut(&x)
			if _, e := DecodeBotMakerRosterOriginalReadV1(raw(x), pin, 110); e == nil {
				t.Fatal("unscoped original proof accepted")
			}
		})
	}
	for _, alias := range []struct {
		name string
		ref  string
		key  ed25519.PublicKey
	}{
		{"checkpoint-key", "other-role", pin.Roster.CheckpointKey},
		{"checkpoint-ref", pin.Roster.Current.CheckpointSignerRef, otherKey.Public().(ed25519.PublicKey)},
	} {
		t.Run(alias.name, func(t *testing.T) {
			bad := pin
			bad.Roster.OtherAuthorityRefs = []string{alias.ref}
			bad.Roster.OtherAuthorityKeys = []ed25519.PublicKey{alias.key}
			if _, ok := OwnBotMakerRosterOriginalProofPinV1(bad); ok {
				t.Fatal("independent checkpoint authority alias accepted")
			}
			if VerifyBotMakerRosterOriginalCheckpointV1(bad, cpRaw, cpSig, 110) {
				t.Fatal("otherwise valid checkpoint accepted with aliased other authority")
			}
		})
	}
	bad := pin
	bad.Roster.RosterKey = bad.Roster.Current.RecoverySigner
	if _, ok := OwnBotMakerRosterOriginalProofPinV1(bad); ok {
		t.Fatal("recovery and roster signer alias")
	}
}
