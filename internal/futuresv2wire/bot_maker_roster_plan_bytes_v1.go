package futuresv2wire

import (
	"bytes"
	"encoding/json"
)

// Only actual plan bytes for the complete fixed native roster lineage.
// This is a read-only data contract, not a signature or mutation token.
type BotMakerRosterPlanBytesItemV1 struct {
	Kind, PlanSHA256 string
	Plan             []byte
}
type BotMakerRosterPlanBytesReadV1 struct {
	PlanReaderApprovalRef, RosterReaderApprovalRef, RosterSHA256, RosterReaderSHA256 string
	PlanReadExpiresUnix                                                              int64
	Plans                                                                            []BotMakerRosterPlanBytesItemV1
}
type botMakerRosterPlanBytesRawV1 struct {
	Version                 int               `json:"version"`
	PlanReaderApprovalRef   string            `json:"planReaderApprovalRef"`
	RosterReaderApprovalRef string            `json:"rosterReaderApprovalRef"`
	RosterSHA256            string            `json:"rosterSha256"`
	RosterReaderSHA256      string            `json:"rosterReaderSha256"`
	PlanReadExpiresUnix     int64             `json:"planReadExpiresUnix"`
	Plans                   []json.RawMessage `json:"plans"`
}
type botMakerRosterPlanItemRawV1 struct {
	Kind       string `json:"kind"`
	PlanSHA256 string `json:"planSha256"`
	PlanBytes  string `json:"planBytes"`
}

func DecodeBotMakerRosterPlanBytesV1(raw, rosterRaw []byte, expectedScope BotMakerRosterScopeV1, expectedPlanReadApproval string, now int64) (BotMakerRosterPlanBytesReadV1, error) {
	var z BotMakerRosterPlanBytesReadV1
	if len(raw) == 0 || len(raw) > 24<<20 || len(rosterRaw) == 0 || len(rosterRaw) > 1<<20 || !expectedScope.Valid() || !ownerModeIDsV3(expectedPlanReadApproval) || now < 1 {
		return z, ErrOwnerModeInvalidV3
	}
	raw, rosterRaw = bytes.Clone(raw), bytes.Clone(rosterRaw)
	roster, e := DecodeBotMakerRosterV1(rosterRaw)
	if e != nil || roster.Scope() != expectedScope || roster.ReadExpiresUnix <= now {
		return z, ErrOwnerModeInvalidV3
	}
	var p botMakerRosterPlanBytesRawV1
	if !ownerModeReadObjectV3(raw, &p, "version", "planReaderApprovalRef", "rosterReaderApprovalRef", "rosterSha256", "rosterReaderSha256", "planReadExpiresUnix", "plans") ||
		p.Version != 1 || p.PlanReaderApprovalRef != expectedPlanReadApproval || p.RosterReaderApprovalRef != expectedScope.ReaderApprovalRef ||
		p.RosterSHA256 != expectedScope.RosterSHA256 || p.RosterReaderSHA256 != ownerModeDigestV3(rosterRaw) || p.PlanReadExpiresUnix <= now || p.PlanReadExpiresUnix > roster.ReadExpiresUnix ||
		len(p.Plans) == 0 || len(p.Plans) > 1088 {
		return z, ErrOwnerModeInvalidV3
	}
	type need struct{ kind, sha string }
	needed := []need{}
	seen := map[string]string{}
	add := func(kind, ph string) bool {
		if !ownerModeDigestsV3(ph) {
			return false
		}
		if old, ok := seen[ph]; ok {
			return old == kind
		}
		if len(needed) >= 1088 {
			return false
		}
		seen[ph] = kind
		needed = append(needed, need{kind, ph})
		return true
	}
	for _, x := range roster.Orders {
		o, e := decodeBotMakerOrderV1(x)
		if e != nil {
			return z, e
		}
		var s BotMakerRosterEntryV1
		if json.Unmarshal(o.Scope, &s) != nil || !add("OPEN", s.PlanSHA256) {
			return z, ErrOwnerModeInvalidV3
		}
		for _, fraw := range o.MakerFills {
			f, e := decodeBotMakerFillV1(fraw)
			if e != nil || !add("OPEN", f.PlanSHA256) {
				return z, ErrOwnerModeInvalidV3
			}
		}
		if o.OrderType == "LIMIT" && o.State == "CANCELED" {
			var c BotMakerCancelV1
			if json.Unmarshal(o.Terminal, &c) != nil || !add("CANCEL", c.PlanSHA256) {
				return z, ErrOwnerModeInvalidV3
			}
		}
	}
	if len(needed) != len(p.Plans) {
		return z, ErrOwnerModeInvalidV3
	}
	out := make([]BotMakerRosterPlanBytesItemV1, 0, len(needed))
	total := 0
	for k, b := range p.Plans {
		var x botMakerRosterPlanItemRawV1
		if !ownerModeReadObjectV3(b, &x, "kind", "planSha256", "planBytes") || x.Kind != needed[k].kind || x.PlanSHA256 != needed[k].sha {
			return z, ErrOwnerModeInvalidV3
		}
		plan, ok := ownerModeRecoveryB64V3(x.PlanBytes, 128<<10)
		if !ok || ownerModeDigestV3(plan) != x.PlanSHA256 {
			return z, ErrOwnerModeInvalidV3
		}
		total += len(plan)
		if total > 16<<20 {
			return z, ErrOwnerModeInvalidV3
		}
		if x.Kind == "OPEN" {
			q, e := DecodeOwnerModePlanV3(plan)
			if e != nil || q.Intent.ReleaseRef != expectedScope.ReleaseRef || q.Intent.ReleaseEpoch != expectedScope.ReleaseEpoch || q.Intent.Symbol != expectedScope.Symbol {
				return z, ErrOwnerModeInvalidV3
			}
		} else {
			q, e := DecodeAtomicV3CancelPlan(plan)
			if e != nil || q.Kind != "CANCEL" || q.ReleaseRef != expectedScope.ReleaseRef || q.ReleaseEpoch != expectedScope.ReleaseEpoch || q.Symbol != expectedScope.Symbol {
				return z, ErrOwnerModeInvalidV3
			}
		}
		out = append(out, BotMakerRosterPlanBytesItemV1{x.Kind, x.PlanSHA256, plan})
	}
	return BotMakerRosterPlanBytesReadV1{p.PlanReaderApprovalRef, p.RosterReaderApprovalRef, p.RosterSHA256, p.RosterReaderSHA256, p.PlanReadExpiresUnix, out}, nil
}
