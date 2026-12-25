package futureslifecycle

import (
	"crypto/ed25519"
	w "github.com/dex/bots/internal/futuresv2wire"
)

// Exact current signed market/checkpoint pin comparison for protected
// native roster verification. The prior ad hoc per-order fill observation
// is intentionally retired from the dynamic runner.
func marketRecoveryPinV1(c NativeBotV3Config, m verifiedStrategyMarketV1, p w.OwnerModeRecoveryPinV3) bool {
	return p.ReleaseRef == m.m.ReleaseRef && p.ReleaseEpoch == m.m.ReleaseEpoch && p.Symbol == m.m.Symbol && p.WriterID == m.m.WriterID &&
		p.WriterGeneration == m.m.WriterGeneration && p.LeaseSHA256 == m.m.WriterLeaseSHA256 && p.CurrentCheckpointRef == m.m.CheckpointRef &&
		p.CurrentSourceSequence == m.m.SourceSequence && p.CurrentBookSequence == m.m.BookSequence && p.CurrentSourceSHA256 == m.m.SourceSHA256 &&
		p.CurrentBookSHA256 == m.m.BookSHA256 && p.CheckpointSignerRef == c.CheckpointSignerRef && p.CheckpointSignerSHA256 == shaBytes(c.CheckpointSigner) &&
		p.RecoverySignerRef == c.RecoverySignerRef && len(p.RecoverySigner) == ed25519.PublicKeySize && shaBytes(p.RecoverySigner) == c.RecoverySignerSHA256
}
