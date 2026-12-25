package futuresv2wire

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func TestBotConsumptionRecoveryV1PositiveAndFailClosed(t *testing.T) {
	for _, kind := range []string{"OPEN", "CANCEL"} {
		t.Run(kind, func(t *testing.T) {
			var qraw, rr, rm, rs []byte
			var r ownerModeRecoveryReadV3
			var pin OwnerModeRecoveryPinV3
			if kind == "OPEN" {
				f := newRecoveryFixtureV3(t, "post-only")
				qraw, r = f.plan, f.r
				pin, rr, rm, rs = f.sealed(t, nil)
			} else {
				f := newExitRecoveryFixtureV3(t, "CANCEL")
				qraw, r = f.plan, f.r
				pin, rr, rm, rs = f.sealed(t)
			}
			gk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{21}, ed25519.SeedSize))
			ck := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{22}, ed25519.SeedSize))
			sk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{23}, ed25519.SeedSize))
			h := modeFixtureHashV3("a")
			pin.CheckpointSignerSHA256 = ownerModeDigestV3(ck.Public().(ed25519.PublicKey))
			p := BotConsumptionRecoveryPinV1{Current: pin, ReaderApprovalRef: "fixture-reader", BotID: "fixture-bot", SpecSHA256: h, LocalPlanSHA256: h,
				GrantIssuerRef: "fixture-issuer", GrantKeyRef: "fixture-issuer-key", GrantKey: gk.Public().(ed25519.PublicKey),
				CheckpointKey: ck.Public().(ed25519.PublicKey), ConsumptionSignerRef: "fixture-consumption", ConsumptionKey: sk.Public().(ed25519.PublicKey)}
			cp := recoveryJSONV3(t, botConsumptionCheckpointV1{3, pin.CurrentCheckpointRef, pin.ReleaseRef, pin.ReleaseEpoch, pin.Symbol, pin.WriterID, pin.WriterGeneration, pin.CurrentSourceSequence, pin.CurrentBookSequence, pin.CurrentSourceSHA256, pin.CurrentBookSHA256, 110, pin.ExpiresUnix})
			cps := ed25519.Sign(ck, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), cp...))
			in := BotConsumptionInputsV1{Kind: kind, Plan: qraw, Checkpoint: cp, CheckpointSignature: cps, Original: AtomicV3SignedObservationReply{rr, rm, rs}}
			var client, order, action, openPlan, openGrant, openOutcome string
			if kind == "OPEN" {
				q, e := DecodeOwnerModePlanV3(qraw)
				if e != nil {
					t.Fatal(e)
				}
				p.OwnerID = q.Intent.OwnerID
				g := OpeningGrantV1{Version: 1, Purpose: OpeningGrantPurposeV1, GrantRef: "fixture-grant", Nonce: "fixture-nonce", IssuerRef: p.GrantIssuerRef, IssuerKeyRef: p.GrantKeyRef, IssuerRole: OpeningGrantIssuerRoleV1,
					BotID: p.BotID, OwnerID: p.OwnerID, BotSpecSHA256: p.SpecSHA256, BotPlanID: p.LocalPlanSHA256, ClientID: q.Intent.ClientID, OrderID: q.Intent.OrderID,
					Symbol: q.Intent.Symbol, ReleaseRef: q.Intent.ReleaseRef, ReleaseEpoch: q.Intent.ReleaseEpoch, WriterID: q.WriterID, WriterGeneration: q.WriterGeneration, WriterLeaseSHA256: h,
					SourceHeadSHA256: q.SourceHeadSHA256, BookHeadSHA256: q.BookHeadSHA256, BookSequence: q.BookSequence, CheckpointRef: q.CheckpointRef, CheckpointSequence: q.CheckpointSequence,
					IntentSHA256: q.IntentSHA256, PlanSHA256: r.PlanSHA256, IssuedUnix: 101, ExpiresUnix: 109}
				in.Grant, e = EncodeOpeningGrantV1(g)
				if e != nil {
					t.Fatal(e)
				}
				in.GrantSignature = ed25519.Sign(gk, append([]byte(OpeningGrantDomainV1), in.Grant...))
				client, order, action = g.ClientID, g.OrderID, q.PlanRef
			} else {
				q, e := DecodeAtomicV3CancelPlan(qraw)
				if e != nil {
					t.Fatal(e)
				}
				// Exact canonical fixture exit plan uses the original fixture client "long".
				p.OwnerID = q.First.OwnerID
				client = "long"
				order = q.First.OrderID
				action = q.ActionRef
				// Reuse fixture exact original exit refs, which may not have a live
				// exit- prefix in older source fixtures. Construct a dedicated fixture
				// only when valid; source test explicitly validates the actual grant.
				g := CancelGrantV1{Version: 1, Purpose: CancelGrantPurposeV1, GrantRef: "fixture-grant", Nonce: "fixture-nonce", IssuerRef: p.GrantIssuerRef, IssuerKeyRef: p.GrantKeyRef, IssuerRole: CancelGrantIssuerRoleV1,
					BotID: p.BotID, OwnerID: p.OwnerID, BotSpecSHA256: p.SpecSHA256, BotPlanID: p.LocalPlanSHA256, ClientID: client, OrderID: order, Symbol: q.Symbol, ReleaseRef: q.ReleaseRef, ReleaseEpoch: q.ReleaseEpoch,
					OpeningIntentSHA256: h, OpeningPlanSHA256: h, OpeningGrantSHA256: h, OpeningOutcomeSHA256: h, ExitActionRef: q.ActionRef, ExitEffectID: q.EffectID, ExitPlanSHA256: r.PlanSHA256,
					ExpectedOrderVersion: q.First.Version, RemainingQtyRaw: q.First.QtyRaw, RemainingRiskRaw: q.First.RiskRaw, RemainingFeeRaw: q.First.FeeRaw,
					WriterID: q.WriterID, WriterGeneration: q.WriterGeneration, WriterLeaseSHA256: h, SourceSHA256: q.SourceSHA256, BookSHA256: q.BookSHA256, SourceSequence: q.SourceSequence, BookSequence: q.BookSequence,
					CheckpointRef: q.CheckpointRef, IssuedUnix: 101, ExpiresUnix: 109}
				in.Grant, e = EncodeCancelGrantV1(g)
				if e != nil {
					t.Fatal(e)
				}
				in.GrantSignature = ed25519.Sign(gk, append([]byte(CancelGrantDomainV1), in.Grant...))
				openPlan, openGrant, openOutcome = h, h, h
			}
			l, e := BotConsumptionLookupForV1(p, kind, in.Plan, in.Grant, in.GrantSignature)
			if e != nil {
				t.Fatal(e)
			}
			reader := BotConsumptionReaderV1{Version: 1, GrantKind: kind, ReaderApprovalRef: p.ReaderApprovalRef, ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol,
				WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, LeaseSHA256: pin.LeaseSHA256, BotID: p.BotID, OwnerID: p.OwnerID, BotSpecSHA256: p.SpecSHA256, BotPlanID: p.LocalPlanSHA256,
				ClientID: client, OrderID: order, ActionKey: action, IssuerRef: p.GrantIssuerRef, IssuerKeyRef: p.GrantKeyRef, IssuerKeySHA256: ownerModeDigestV3(p.GrantKey),
				GrantRef: l.GrantRef, Nonce: l.Nonce, GrantEvidenceSHA256: l.GrantEvidenceSHA256, PlanSHA256: r.PlanSHA256, OutcomeSHA256: r.OutcomeSHA256, NativeTxSHA256: h,
				OpeningPlanSHA256: openPlan, OpeningGrantSHA256: openGrant, OpeningOutcomeSHA256: openOutcome, PreSourceSequence: r.PreSourceSequence, PreBookSequence: r.PreBookSequence,
				PreSourceSHA256: r.PreSourceSHA256, PreBookSHA256: r.PreBookSHA256, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostSourceSHA256: r.PostSourceSHA256, PostBookSHA256: r.PostBookSHA256,
				CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256}
			in.Reader = recoveryJSONV3(t, reader)
			m, e := PrepareBotConsumptionManifestV1(p, in, 115)
			if e != nil {
				t.Fatal(e)
			}
			sig := ed25519.Sign(sk, append([]byte(BotConsumptionRecoveryDomainV1), m...))
			v, e := VerifyBotConsumptionRecoveryV1(p, in, m, sig, 116)
			if e != nil {
				t.Fatal(e)
			}
			raw, ok := v.Original()
			if !ok || ownerModeDigestV3(raw) != r.OutcomeSHA256 {
				t.Fatal("missing exact original")
			}
			if _, e = VerifyBotConsumptionRecoveryV1(p, in, m, sig, 120); e == nil {
				t.Fatal("expired proof")
			}
			bad := in
			bad.Reader = nil
			if _, e = VerifyBotConsumptionRecoveryV1(p, bad, m, sig, 116); e == nil {
				t.Fatal("missing positive consumption accepted")
			}
			copyReader := reader
			copyReader.NativeTxSHA256 = modeFixtureHashV3("b")
			bad = in
			bad.Reader = recoveryJSONV3(t, copyReader)
			if _, e = VerifyBotConsumptionRecoveryV1(p, bad, m, sig, 116); e == nil {
				t.Fatal("changed native lineage accepted")
			}
			wrong := p
			wrong.ConsumptionKey = p.Current.RecoverySigner
			if _, e = PrepareBotConsumptionManifestV1(wrong, in, 115); e == nil {
				t.Fatal("nonindependent signer")
			}
			copyReader = reader
			copyReader.OutcomeSHA256 = modeFixtureHashV3("b")
			bad = in
			bad.Reader = recoveryJSONV3(t, copyReader)
			if _, e = PrepareBotConsumptionManifestV1(p, bad, 115); e == nil {
				t.Fatal("receipt mismatch was signable")
			}
		})
	}
}
