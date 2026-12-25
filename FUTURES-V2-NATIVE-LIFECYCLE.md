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

## Separate signed terminal CANCEL grant V1

The native CANCEL codec is the exact CANCEL-only subset of the dedicated
backend exit plan and original JSONB receipt source at commit
`ad1b94cd342c37a7f1ef6fe5c56fcfeee1b2293b`, file SHA-256
`ddf08127c184ec8d67730c29f513f0c5f50b3254e84da036d5552759e0b59c0f`.
It accepts neither whole/partial paired close nor V1. The cancel plan uses
the native ordered JSON shape. The original receipt is matched to its
exact plan, canceled order/version+1, remaining quantity and released
risk+fee hold, with zero paired-close or trading effect fields. The raw
PostgreSQL JSONB bytes are hashed as received, never reconstructed.

The distinct bot cancel grant uses the domain
`BITDX_FUTURES_V3_BOT_CANCEL_GRANT_V1\n` with exact canonical
`CancelGrantV1` fields, separate independently admitted issuer/key pins
and protocol role label `BOT_CANCEL_GRANT_ISSUER_V1`. It binds the exact
bot, owner, immutable spec, original opening plan/intent/grant/outcome and
canonical native exit plan/action/effect, independently observed current
order version and remaining quantity/risk/fee, scope, current custody and
policy via the exit plan, writer lease and current source/Book/checkpoint.
The grant cannot predict a future receipt digest. The separately observed
original receipt digest can be retained only after matching canonical exit
plan/shape constraints. It is not proof of current native terminal state.

The local serializable owner/revision CAS retains only bounded evidence
digests. Opening and cancel grant nonce/reference hashes share one stable
issuer uniqueness domain, preventing local reuse after key rotation or
role change. Backend global nonce CAS and independent owner/exit approval
are still mandatory. The final independently signed current exit recovery
proof must prove the exact order terminal/absent and current post-state;
it remains a separate native producer dependency. Open filled lots and
other unresolved effects are not erased by canceling a resting remainder.
No successful STOPPED state, deletion, compensation or retry of an
unknown native action is available from these local shape observations.

Only after that native authority and its independent readback are wired,
reviewed and tested may the reducer permit a next order, mark RUNNING after
all required initial orders have verified receipts, or mark STOPPED after
every exact owner/order/version terminal result is independently proven.
Uncertain or partial start must remain held and preserve the original
ledger and journal evidence. A locally committed journal does not prove the
wallet or matcher commit, nor can it fence an older running process.

## Protected native execution and current recovery (unmounted)

The committed backend private V3 transport at `0ff93b22` supplies the
exact dedicated bot opening and CANCEL endpoints. The wire mirror
`atomic_transport_v3.go` is byte-identical (SHA-256
`e16f561c907bbb172e9f0034bfd00d42e48fbfb2ef0a331c924d25cb3e04dc6d`).
The stock original-opening recovery verifier mirrors backend `4f94da3`;
the exit verifier deliberately keeps only its CANCEL branch.

`NativeBotCoordinatorV3` is executable source with explicit protected
configuration, not a mounted feature. It requires scoped bot identity,
independent opening/cancel/checkpoint/recovery key pins, a TLS 1.3
client identity and pinned, normally verified native server at an explicit
private or loopback IPv4 address and port. It cannot
use a user ticket, generic URL path, redirect, proxy or bearer token.
The independently signed pre-checkpoint must match the expected current
fence; the exact bot grant binds the writer lease digest, and the native
endpoint additionally verifies actual current role, owner/maker/policy
and global nonce consumption. A serializable owner/revision CAS commits
the immutable dispatch digest before the sole request. Any ambiguous
HTTP, lost acknowledgement or DB commit remains held without resending.

A definite authenticated original response is decoded and recorded
separately from shape-only receipts. Independent recovery uses the
distinct committed signature/domain, a separately signed current
checkpoint, the same writer/lease and exact original receipt bytes.
Only an immediate matching signed source/Book observation can record
the corresponding verified effect. Earlier effects must be confirmed
before another initial request can be dispatched. CANCEL removes the
exact order and releases its residual hold, not prior filled lots.

These proof and dispatch markers are retained as hashes and are not a
live worker, perpetual lease, or current no-obligation assertion.
After a lost direct acknowledgement, the native original read schema
does not independently prove bot grant consumption; a separately
authorized global bot-consumption readback remains necessary. The new
coordinator is not mounted in Start/StartAll/Stop, and does not write
RUNNING/STOPPED or delete data. Actual positive lifecycle integration
needs protected deployed roles, current head and lease provider,
durable global consumption/recovery after uncertainty, real strategy
worker fencing/activation and terminal aggregate proof. No keys,
credentials, DB migration, live requests or funding are supplied here.

## Protected worker lifecycle and original consumption recovery

Backend commit `d8a7d555553b164cb9aa02684320ffccf5e5f31e` supplies
the additive restricted original bot-consumption reader and signature
contract. The local mirror retains OPEN/CANCEL only, including the exact
original grant codecs and independent consumption signature verifier.
The protected reader verifies the global same-transaction consumption,
original outcome/witness and current writer scope; absence is a refusal,
not a reason to send again. A distinct independently pinned
consumption signer and an independently signed current checkpoint and
original native recovery are required. Historical original grant keys
can be explicitly retained for read-only verification after rotation.
Signed consumption is recorded separately from a definite direct HTTP
reply. Unknown delivery cannot be promoted by unsigned or ordinary
owner-recovery material.

The unmounted `ProtectedStrategySupervisorV1.Run` source is a single
owned fixed-plan strategy worker. Its protected typed provider supplies
exact canonical native opening/cancel requests, separate current
checkpoint/recovery observations, and actual signed worker-role
admission. It never uses a public user route or legacy engine strategy.
The distinct `BITDX_FUTURES_V3_BOT_WORKER_LEASE_V1\n` signed
permit fixes bot, owner, strategy spec, local plan, release/epoch,
worker generation/lease, prior external fence generation and actual
current writer and source/Book checkpoint. No worker role, signer or
plan provider is generated in this repository.

The serializable owner/revision CAS retains bounded run history
alongside the immutable original order journal. One owned worker
claims its independently fenced generation before dispatch; replay
of a claimed native request is never sent again. A restart can
reconcile a positive actual globally consumed original, or it holds
the uncertainty. After all required openings are committed and
independently verified, a fresh complete current signed Book and
aggregate original receipt proof, plus a matching signed READY
permit, allow the protected CAS to set RUNNING while this actual
worker enters its monitor loop. The worker checks its bounded permit
and protected heartbeat; lease or scope loss holds it. A persisted
RUNNING row alone never proves a worker survived a restart.

A stop signal drains the owned submission loop, requires a separate
signed DRAIN permit, and authorizes exact independently approved
native CANCEL only for known originally resting orders. A
CLAIM_DRAIN permit permits fenced restart of stop-only reconciliation,
and the immutable stop-only claim remains durable even if the process
crashes before recording DRAIN. No subsequent run may resume openings.
All required original terminal
receipts and a fresh complete current Book proving the exact order
IDs absent, and a matching signed TERMINAL permit, are necessary
before STOPPED. Unknown or incomplete partial start/stop remains
held; confirmed prior fills, lots, original receipts and other
obligations remain intact. This code never deletes them. The current
stock peer read returns a complete current Book only if one original
post-image is still exactly current; a different current head
without a signed full image fails closed.

This is a bounded, fixed immutable initial-plan worker source, not a
verified dynamic Grid/DCA/TWAP replenishment planner. No actual
strategy-worker admission/fence or per-order independently approved
plan producer is mounted in the backend; its separate protected
identity and actual signers must be supplied and independently
verified. Existing production Start/StartAll/Stop remain held by
default, and no real role, balance, network request, worker, database
transaction or native order has been executed in source tests.

## Protected dynamic intent planning and replenishment (unmounted)

The separate `nativeFuturesDynamicStrategyV1` owner journal does not
convert or erase a prior fixed-plan, GTC or historical bot state. Each
immutable cycle binds the root bot/spec/release, deterministic strategy
trigger, current signed market evidence, exact proposed quantities and
levels, immutable minimum verified market/terminal expiry, and a new
canonical child V3 plan/order namespace. The child
uses the same concrete native coordinator, owner revision CAS, signed
bot grants, independent native receipts and positive consumption readback.
Actual maker terminal trigger history and grant nonce/ref hashes remain
append-only across cycles; a repeated terminal order cannot generate
another child. Storage bounds fail held rather than evicting evidence.

The implemented formulas mirror existing source: Grid splits quote
investment by grid count then divides by level price and floors to lot;
DCA uses amount/mid, first immediate and next interval after actual
complete decision; TWAP divides total base quantity by slice count,
floors each slice to lot and uses the existing duration/slices schedule.
No extra leverage multiplier, rates, fee funding, budget cap or
invented remainder is introduced. Engine fixed raw scale is 1e8.
Off-tick/fractional levels, unknown lot/price/current bounds and
partial/uncertain IOC effects fail held. TWAP does not infer an omitted
fill or increase a later slice to compensate.

A separately configured market observer signs exact bot/strategy/
worker/current writer checkpoint identity, actual lot/tick/quantity/
price bounds and approved mode. Only explicit ISOLATED stock scope,
independently approved noncrossing post-only GTC Grid and bounded
MARKET IOC DCA/TWAP are proposed by this source. The previous generic
GTC is not silently converted, Cross/BI2X/nonzero fee routes are not
assumed, and an opposite Grid opening requires explicit approval of
that native opening behavior. Grid replenishment now consumes the exact
protected native maker-roster observation. The independently admitted
worker READBACK scope binds the actual reader approval, immutable local
child/owner/spec and current head. The distinct roster signature, every
original recovery proof, complete actual maker-fill ordered versions
and remaining quantities, and independently signed current complete
Book/source must all verify. Only complete actual FILLED quantity can
replenish; cancellation, partial fill, absent public order, missing or
unknown proof cannot.

The protected dynamic worker source claims an independently fenced
worker generation, persists a candidate child before any dispatch,
requests exact admitted native plan/grant material from the typed
producer, and executes only through the existing guarded native client.
The stock-only preparation adapter now accepts the canonical matcher
native prestate and preparation-grant wire, verifies the independent
checkpoint and preparation signatures, and reproduces the proposed
FIFO plan from the complete actual current images. It compares exact
canonical bytes and requires separate native owner, maker, policy,
checkpoint and bot-opening signatures over that exact plan before
returning an existing one-use dispatch task. The durable slot, worker
generation, revision, lease digest and original economic expiry are
rechecked before and after preparation and final approval. The raw
writer lease is requested separately for the exact dedicated current
prestate read and direct execution, and never passed to either
approval source. After final independent signatures, two fresh native
current reads must agree byte-for-byte, verify the same signed current
source/Book, and reproduce the same canonical proposal before any
dispatch task is returned. The stock reader uses the agreed dedicated
private IPv4 mTLS endpoint and independent reader URI/certificate,
not an original-outcome reader or generic user route. A generic opening callback
cannot substitute for this adapter.
Every first opening claim and send must occur before its immutable
market/terminal expiry; a stale unsent slot holds rather than being
silently re-planned. Actual original reconciliation and drain remain
available after planning expiry.
An existing dispatch is never sent again. A positive separately
signed global consumption read can reconcile a lost acknowledgement;
new child-plan-specific reader approval must come from the independent
worker authority, not be inferred from the recovery response. A
durable stop-only claim/drain forbids all future opening cycles and
can perform exact native CANCEL only after a positive current OPEN
maker-roster observation proves the precise order version, remaining
quantity and current head. A complete actual filled maker terminal is
skipped; refusal or absent proof never authorizes cancellation or
deletion. All original fills and lots are preserved.

The external independently admitted preparation/final-approval,
current-market, worker admission, writer-lease and complete maker-order
terminal observation providers remain unmounted; concrete protected
role provisioning and actual connections are not established by these
typed source contracts. No dynamic RUNNING or STOPPED assertion
is made by planning or the bounded drain; complete dynamic terminal
aggregate and actual live worker/role provisioning remain separate.
The protected known-terminal aggregate component now enumerates all
locally initiated children with their exact reconciled originals and any
native cancellation receipts. It requires complete independently
signed positive terminal roster batches sharing the current head,
worker lease and revision before returning its opaque evidence. Its
bounded 1024-child safety refusal is not a product limit. Unattempted
local slots, missing effects or a known-roster proof alone cannot prove
the absence of extra native or legacy obligations. The distinct
native root-wide coverage and independently admitted worker TERMINAL
fence must also verify before any positive status or cleanup.
The current-release root coverage adapter mirrors the committed native
root verifier exactly and obtains the complete local expected lineage
from the durable drain journal. It requires independently admitted root
and batch scopes, a distinct configured root signer, exact ordered
native terminal coverage of all qualifying grants (including otherwise
unaccounted prior specifications and unconsumed grants as refusal), and
the same current source/Book head and local revision. A separately
verified worker TERMINAL permit binds that exact positive aggregate.
These are current-release evidence components, not an assertion that
older-release, legacy or otherwise independent obligations are absent.
The explicitly configured optional terminal runner has a separate
prior-scope and physical-worker proof contract and a final owner-row
serializable CAS. The prior inventory authority must supply actual
complete all-other-native-Futures and all-legacy-Futures source reads
with exact original/disposition evidence and no unresolved orders,
grants or mutations; retained financial obligations stay in approved
custody. Fresh inception additionally requires an independently pinned
birth receipt, not local empty state. The separate physical fence
authority must attest the complete worker registry, all prior workers
actually terminated/effect-fenced and the current dispatch generation
stopped/effect-fenced (its control-only final CAS may finish). Both
signatures bind the exact root, owner, revision, current native proof,
worker terminal proof and fresh horizon. Only that opaque complete
transition may persist historical STOPPED evidence. The ordinary
constructor remains held, terminal roots cannot reopen or mutate, and
deletion is still prohibited. Actual authoritative prior inventory,
registry/fence, role keys and providers are not implemented/provisioned
by this code. A root with no locally initiated native effect also
remains held until a positive exhaustive native zero-effect contract
exists; no local-empty absence inference.
The explicit fixed root transport constructor uses the byte-identical
committed native root signer-only wire. Each independently signed
maker-roster batch is bounded, owned, locally verified and reconciled
against the complete stop journal, with exact same current head.
The existing worker READBACK role must independently admit the pinned
root approval before the one private mTLS root signer POST. Only
scope and ordered signed batches reach that endpoint, never a raw
writer lease/token or caller Reader. The response again requires the
full independent native root verification and unchanged owner revision.
No actual root signer, batch/worker authority or role was mounted.
The separately configured concrete maker-roster provider now composes
the two committed native private roles: fixed discovery reads exact
positive native roster and separately approved complete plan-byte
lineage; the independent signer accepts only separately authenticated
original/current inputs and owns its two native roster reads. Every
requested local entry and current worker READBACK is bound before
discovery; the exact scoped immutable plans are derived from that
native read, not from arbitrary plan identifiers. Only an independently
admitted original/current proof source for the complete roster may
return corresponding signed original observations (including actual
maker/taker lineage). The client locally verifies them before asking
the independent signer, verifies the returned same roster, and rechecks
the owner revision. The two private role identities and the root
signer transport cannot alias. Actual original/current roster-specific
authority, role keys, protected configuration and native services
remain separate prerequisites; missing proofs hold without signer
request or effect.

The two-order Grid stop/replacement synthetic regression verifies the
local stop-first refusal and claim-first uncertain response hold: no
resend, unsigned consumption/recovery, fabricated terminal roster, or
mutation of the earlier local receipt lineage. A later isolated native
test must verify the real replacement-first lost-ACK original receipt,
one-use reconciliation, original fills preserved, and only exact
canceled residual custody released once. Neither a stale snapshot nor
a worker terminal permit alone is that native proof.
The source is executable with a genuinely admitted provider, not an
approval issuer or a fallback to legacy Grid/DCA/TWAP/Market Maker.
No new live role/key, DB/DDL, real worker, market query/order, funds,
production operation or deployment was performed.
