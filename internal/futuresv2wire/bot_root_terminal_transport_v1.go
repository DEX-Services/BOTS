package futuresv2wire

// Dedicated independently scoped root coverage signer-only transport.
// No arbitrary Reader/plan query, writer identity/token or signing API.
const BotRootTerminalCoveragePathV1 = "/internal/v3/futures/bot/root-terminal-coverage"
const BotRootTerminalCoverageRequestLimitV1 = 96 << 20
const BotRootTerminalCoverageReplyLimitV1 = 3 << 20

type BotRootTerminalCoverageRequestV1 struct {
	Scope   BotRootTerminalScopeV1        `json:"scope"`
	Batches []BotRootTerminalBatchInputV1 `json:"batches"`
}
type BotRootTerminalCoverageReplyV1 struct {
	Reader    []byte `json:"reader"`
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
