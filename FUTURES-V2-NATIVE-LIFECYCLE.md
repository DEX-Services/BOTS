# Native Futures V2 bot lifecycle

The normal bots service continues to hold Futures execution by default.
The local lifecycle journal under `internal/futureslifecycle` and its
serializable store operations are compiled source, not a mounted gateway.
They do not mark a bot running or stopped, grant a wallet reservation or
operate on a legacy order. Spot and Options remain unchanged.

## Durable local contract

The fresh journal uses a reserved key in the bot's existing JSONB state.
Preparation requires the exact bot owner, symbol, market, strategy, investment
and configuration digest. First preparation requires an initial draft with
empty state, no prior error or started/stopped timestamp. This is only a
local fresh-draft predicate, not independent proof of no obligations. An
existing error with empty state is held. It refuses nonempty historical
strategy state, an existing different plan, or an unexpected status. Local plan and
per-order client identifiers are deterministic. Exact prepare replay returns
the same journal, not permission to resubmit. A serializable row lock and
expected revision compare-and-set prevent competing local advancements.
No status, order, position or financial history is deleted.

An attempt marker is durable before any future private transport invocation.
An unresolved attempt refuses a second attempt, including after restart.
Locally matching observations bind the release, owner, symbol, client and
order identities (including the exact canonical held owner/order derivation),
quantity and fill. Cancellation binds the exact order
version, immutable intent, consent and canonical-command digests, and the
existing owned-cancel effect identity formula. Terminal-shaped cancellation
evidence must preserve fills, position hold and wallet total and exactly
release the open hold. These checks validate structure and conservation only,
not authenticity, approval, current writer generation or actual commitment.
Exact observation replay is a no-op; conflicting evidence refuses. A shape
match cannot authorize the next order, cleanup, deletion or stop.

## Remaining native integration

The matching-engine source has separately authorized, private, mTLS-pinned
held-order and owned-cancel/cancel-state paths. The opening response does
not itself supply a complete signed wallet effect and current order version;
the existing owned-cancel request requires separately admitted consent and
command proof. No reviewed bot identity/admission provider or bot-scoped
native receipt interface is present in the current bots service.

For positive execution, implement and independently verify a private
bot-specific authority that derives the exact owner and bot/plan/operation
from authenticated provisioned scope, not from a JSON identity claim.
Wallet and matcher must independently bind the exact immutable per-order
request, active release/epoch/writer fence, actual reservation/committed
effect and authoritative order ID/version. A lost reply must reconcile the
same request/effect via an independently authenticated read, never issue a
new client ID. Do not substitute the user gateway's ticket or generic
legacy engine endpoints. The current intent model covers only the existing
held LIMIT_GTC opening shape for the exact nine ordinary stock contracts,
with the existing transport's leverage bound (not economic approval). BI2X
requires its separately reviewed authority. Additional V3 modes require the reviewed
canonical counterpart wire and do not follow from this journal.

Only after that native authority and its independent readback are wired,
reviewed and tested may the reducer permit a next order, mark RUNNING after
all required initial orders have verified receipts, or mark STOPPED after
every exact owner/order/version terminal result is independently proven.
Uncertain or partial start must remain held and preserve the original
ledger and journal evidence. A locally committed journal does not prove the
wallet or matcher commit, nor can it fence an older running process.
