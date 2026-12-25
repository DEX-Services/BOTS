package futuresv2wire

const BotMakerRosterDiscoveryPathV1 = "/internal/v3/futures/bot/maker-roster-plan-bytes"
const BotMakerRosterSignerPathV1 = "/internal/v3/futures/bot/maker-roster"
const BotMakerRosterDiscoveryRequestLimitV1 = 8192
const BotMakerRosterDiscoveryReplyLimitV1 = 34 << 20
const BotMakerRosterSignerRequestLimitV1 = 52 << 20
const BotMakerRosterSignerReplyLimitV1 = 2 << 20

// Read-only exact fixed roster/plan approval. The actual reader supplies
// its own roster; callers cannot select arbitrary order/plan identities.
type BotMakerRosterDiscoveryRequestV1 struct {
	Scope                 BotMakerRosterScopeV1 `json:"scope"`
	PlanReaderApprovalRef string                `json:"planReaderApprovalRef"`
}
type BotMakerRosterDiscoveryReplyV1 struct {
	Roster    []byte `json:"roster"`
	PlanBytes []byte `json:"planBytes"`
}

// Exact independent original/current inputs only. No Reader field or raw
// writer credential. The independent signer obtains its own two reads.
type BotMakerRosterSignerInputsV1 struct {
	Checkpoint          []byte                     `json:"checkpoint"`
	CheckpointSignature []byte                     `json:"checkpointSignature"`
	CurrentBook         []byte                     `json:"currentBook"`
	CurrentSource       []byte                     `json:"currentSource"`
	Originals           []BotMakerRosterOriginalV1 `json:"originals"`
}

func (x BotMakerRosterSignerInputsV1) NativeInputs() BotMakerRosterInputsV1 {
	return BotMakerRosterInputsV1{Checkpoint: x.Checkpoint, CheckpointSignature: x.CheckpointSignature, CurrentBook: x.CurrentBook, CurrentSource: x.CurrentSource, Originals: x.Originals}
}

type BotMakerRosterSigningRequestV1 struct {
	Scope  BotMakerRosterScopeV1        `json:"scope"`
	Inputs BotMakerRosterSignerInputsV1 `json:"inputs"`
}
type BotMakerRosterSigningReplyV1 struct {
	Reader    []byte `json:"reader"`
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
