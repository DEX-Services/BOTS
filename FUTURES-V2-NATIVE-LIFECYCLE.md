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
canonical counterpart wire and do not follow from the held GTC journal.

## Separate V3 mode journal and exact shared wire

The existing reviewed V3 codec is copied byte-for-byte from backend commit
`1e4b155dccf9ec43ec6d1872342dca9a755c476e`; its source SHA-256 is
`dabdd8182db00e449d6e3c38d444e43372c170e9886a5c160e69eff3360aa45c`.
It matches matcher commit `962772d0157b32934ffef3d04e77794de94dec46`
except the package declaration. The original synthetic wire tests are
retained unchanged. A separate V3 plan namespace and JSON state key binds
the exact supported IOC/FOK/Market/post-only isolated ordinary mode
economic request by digest. It does not reinterpret the previous ordinary
GTC journal or admit Cross/plain-GTC/BI2X modes by inference.

The new local owner/revision CAS methods prepare deterministic client and
order IDs, then compare canonical producer plan/intent and outcome bytes
against their immutable request and original shared wire receipt checks.
Only shape-correlation digests are retained; raw private plans, lot/custody
data, approval or receipt bytes are not stored in the existing public-facing
bot state. Exact replay is unchanged; any conflicting original plan,
intent or outcome refuses. Shape alone does not authenticate the producer,
bot scope, current writer, actual wallet commit or terminal order version.
There is no sending or success transition. No endpoint or role names are
invented: the dedicated independently approved native bot admission,
original commit readback and separately authorized terminal cancellation
proof are still required before positive mounted orchestration.

## Additional signed opening bot grant V1

The backend and matcher owners agreed a separate opening grant wrapper
around the exact canonical V3 plan, not a substitute for independently
approved owner/maker/policy/custody/current source proofs. Version 1 uses
the exact ordered canonical `OpeningGrantV1` JSON fields and a detached
Ed25519 signature over domain `BITDX_FUTURES_V3_BOT_GRANT_V1\n` followed
by those original bytes. The expected bot issuer/key reference and public
key are independently configured pins; the fixed protocol role label
`BOT_GRANT_ISSUER_V1` and a distinct key are not proof of deployed role
independence. No actual key or issuer is supplied by bots.

The verifier binds the exact local bot owner/spec/plan/client/order, exact
canonical V3 intent and plan digests (which bind mode, policy, custody and
lot), release/epoch and pre-source/Book/checkpoint identity, writer
generation and separately observed current writer lease digest, grant
reference/nonce and validity. Input is bounded and snapshotted before the
local serializable revision CAS under the exact owner. It records grant
and nonce/reference evidence hashes only; exact authorized evidence
replay while current is unchanged, conflicting local reuse refuses. Native
backend single-use grant/nonce CAS remains mandatory across bot plans.

This additional signature check is compiled source, not an issuer or
mounted native order client. The verifier's current fence input must be
provided by an independently authenticated real native proof, not an
echo from the grant. No local positive status, dispatch or receipt
promotion is authorized by the stored hashes. Native terminal cancellation
is a separate producer contract and must not use this opening grant.

Only after that native authority and its independent readback are wired,
reviewed and tested may the reducer permit a next order, mark RUNNING after
all required initial orders have verified receipts, or mark STOPPED after
every exact owner/order/version terminal result is independently proven.
Uncertain or partial start must remain held and preserve the original
ledger and journal evidence. A locally committed journal does not prove the
wallet or matcher commit, nor can it fence an older running process.
