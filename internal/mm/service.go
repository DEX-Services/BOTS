// Package mm is the market-maker funding and lifecycle service. It sits above
// the store and coordinates the invariant: a desk's base_amount/quote_amount
// (DB source of truth), the MM wallet's engine-ledger balances (in-memory,
// restart-wiped), and the underlying bot's tracked inventory must agree.
//
// Funding is admin-attested and per-leg: the admin moves real assets into the
// treasury wallet off-platform — the actual base asset (BTC, ETH, ...) AND the
// actual quote asset (BI2XUSD for both spot and futures) — then records each
// amount here separately. Neither leg is derived from the other by any
// formula; a desk only ever holds what it was explicitly funded with.
// Deposits credit the engine ledger so the bot can quote against it;
// withdrawals debit it, guarded against capital reserved behind live orders.
package mm

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/dex/bots/internal/backend"
	"github.com/dex/bots/internal/engine"
	"github.com/dex/bots/internal/models"
	"github.com/dex/bots/internal/runtime"
	"github.com/dex/bots/internal/store"
	"github.com/dex/bots/internal/strategy"
	"github.com/shopspring/decimal"
)

// collateralAsset returns the currency required by the desk's market. Every
// market — spot and futures alike — quotes and collateralizes in BI2XUSD, the
// platform's internal stable currency; futures collateral used to be real
// USDC, now converts to/settles in BI2XUSD like everything else on the
// exchange. This is the desk's quote-leg asset; the base-leg asset is always
// desk.Base.
func collateralAsset(market models.Market) string {
	return "BI2XUSD"
}

// Service orchestrates market-maker desks: creation, funding, and start/stop.
type Service struct {
	store   *store.Store
	engine  *engine.Client
	backend *backend.Client
	manager *runtime.Manager
}

// NewService builds the MM service.
func NewService(st *store.Store, eng *engine.Client, bk *backend.Client, mgr *runtime.Manager) *Service {
	return &Service{store: st, engine: eng, backend: bk, manager: mgr}
}

// walletFor is the synthetic, per-desk engine account. Isolating each desk's
// funds behind its own wallet keeps one desk's inventory and P/L from touching
// another's.
func walletFor(base string, market models.Market) string {
	return fmt.Sprintf("mm:%s:%s", strings.ToUpper(base), strings.ToLower(string(market)))
}

// Create provisions a new desk: the underlying market_maker bot plus the
// market_makers row that funds it. The desk starts disabled and unfunded; the
// admin funds both legs with Deposit(asset="base") / Deposit(asset="quote")
// and starts it with SetEnabled.
func (s *Service) Create(ctx context.Context, base string, market models.Market, symbol string, cfg map[string]string) (*models.MarketMaker, error) {
	if err := models.RequireNativeFuturesBotAuthority(market); err != nil {
		return nil, err
	}
	base = strings.TrimSpace(base)
	if base == "" {
		return nil, fmt.Errorf("base is required")
	}
	if market != models.Spot && market != models.Futures && market != models.Options {
		return nil, fmt.Errorf("market must be SPOT, FUTURES, or OPTIONS")
	}
	symbol = strings.TrimSpace(symbol)
	if symbol == "" {
		return nil, fmt.Errorf("symbol is required")
	}
	// Refuse desks the engine can never serve: the (symbol, market) pair must
	// have an active order book, else every quote is rejected as unknown
	// symbol. The lookup also yields the engine's canonical spelling and its
	// price/qty granularity — nothing here may upper-case the symbol itself,
	// since engine symbols are case-sensitive and the non-crypto perps carry
	// mixed-case tickers ("CrudeOIL-BI2XUSD", "AAPL.us-BI2XUSD").
	//
	// An OPTIONS row in symbol_configs is keyed by the UNDERLYING spot pair
	// (e.g. "BTC-BI2XUSD"), not any single option contract — each strike/
	// expiry/type gets its own order book, created dynamically by the engine
	// the first time an order touches it (see seed.go/validateAndPrepareOption).
	// The underlying-level row still carries the right base/quote/tick/lot
	// defaults for this desk to quote the whole chain against, so the same
	// lookup works unchanged; only the "one order book" framing in this
	// comment doesn't literally apply to options.
	spec, err := s.store.LookupSymbol(ctx, symbol, string(market))
	if err != nil {
		return nil, fmt.Errorf("no active %s order book for %s — pick a listed market", market, symbol)
	}
	// Trust symbol_configs over the request for both spellings: the base is
	// the engine's own base_currency, and the symbol is the exact string its
	// order books are keyed by.
	symbol, base = spec.Symbol, spec.Base
	tick, lot := spec.Tick, spec.Lot
	wallet := walletFor(base, market)
	// The engine risk-locks this desk wallet by its literal id against Dex-
	// Backend's user_balances, whose foreign key requires a matching users row.
	// Provision it up front so the first Deposit's balance credit succeeds.
	if err := s.backend.EnsureUser(ctx, wallet); err != nil {
		return nil, fmt.Errorf("ensure backend user: %w", err)
	}

	// Seed defaults so a fresh desk's strategy config is valid; any admin-supplied
	// keys override. investment is NOT seeded here — a desk's quote budget is its
	// quote_amount, which starts at 0 and only grows via Deposit(asset="quote").
	// The desk therefore can't start until funded, which is the intended invariant.
	strategyKey := "market_maker"
	defaults := strategy.MMDefaults
	if market == models.Options {
		strategyKey = "options_market_maker"
		defaults = strategy.OptionsMMDefaults
	}
	merged := defaults()
	for k, v := range cfg {
		if v != "" {
			merged[k] = v
		}
	}
	merged["symbol"] = symbol
	if tick.IsPositive() {
		merged["_tickSize"] = tick.String()
	}
	if lot.IsPositive() {
		merged["_lotSize"] = lot.String()
	}
	// Pin the exact-case index ticker. The engine's base_currency IS the
	// Price-Fetcher ticker for every listed market ("BTC", "EURUSD", "GOLD",
	// "CrudeOIL", "AAPL.us"), so it addresses the Redis key directly. Without
	// this the reader would fall back to deriving the base from the symbol,
	// which upper-cases and so misses "price:CrudeOIL" / "price:AAPL.us"
	// entirely — a desk that can never see a fresh index and never quotes.
	merged["_indexTicker"] = base
	delete(merged, "investment")

	bot := &models.Bot{
		// The bot trades under the desk wallet itself, NOT a shared account:
		// the engine serializes MM ladder-replaces per account (see the
		// engine's mmAccountLocks), so N desks all trading as one shared user
		// contend on a single 8s lock and 409 "replace already in flight"
		// under requote storms. Wallet == UserID makes each desk a distinct
		// engine account, and deposits into the desk are then the full,
		// self-contained sizing source for the strategy.
		UserID:        wallet,
		WalletAddress: wallet,
		Name:          fmt.Sprintf("MM %s %s", base, market),
		Strategy:      strategyKey,
		Market:        market,
		Symbol:        symbol,
		Investment:    "0",
		Config:        merged,
		IsPublic:      false,
		Status:        models.StatusStopped,
	}
	if err := s.store.Create(ctx, bot); err != nil {
		return nil, fmt.Errorf("create mm bot: %w", err)
	}

	desk := &models.MarketMaker{
		Base:          base,
		Market:        market,
		Symbol:        symbol,
		WalletAddress: wallet,
		BotID:         bot.ID,
		BaseAmount:    "0",
		QuoteAmount:   "0",
		Enabled:       false,
	}
	if err := s.store.CreateMM(ctx, desk); err != nil {
		// Roll back the orphan bot so a failed desk create leaves no trace.
		_ = s.store.Delete(ctx, bot.ID)
		return nil, fmt.Errorf("create mm desk: %w", err)
	}
	return desk, nil
}

// legAsset resolves the logical leg name ("base" or "quote") to the concrete
// asset symbol for this desk (e.g. "BTC" / "BI2XUSD").
//
// FUTURES and OPTIONS desks have no base leg at all: a futures desk margins
// its position in the quote currency and never moves the base asset (see the
// futures settlement handler, which only ever debits/credits the quote); an
// options desk is the same — it only ever writes/buys premium in the quote
// currency (see settlement.OptionsSettlement, which never touches a base-
// asset balance either). Both desks' "base" is just the contract's
// underlying ticker, not a holdable balance. Refuse the leg here with that
// explanation rather than letting the request reach Dex-Backend and come
// back as a bare "unsupported asset".
func legAsset(desk *models.MarketMaker, leg string) (string, error) {
	switch leg {
	case "base":
		if desk.Market == models.Futures || desk.Market == models.Options {
			return "", fmt.Errorf("a %s desk has no base leg — it margins in %s; fund the quote leg instead", desk.Market, collateralAsset(desk.Market))
		}
		return desk.Base, nil
	case "quote":
		return collateralAsset(desk.Market), nil
	default:
		return "", fmt.Errorf("asset must be %q or %q", "base", "quote")
	}
}

// legMarket returns the engine/backend market pool leg's balance actually
// lives in — NOT always desk.Market. The base leg (a spot desk's holdable
// asset) always lives in the SPOT pool regardless of the desk's own
// market, since legAsset already refuses a base leg for a Futures/Options
// desk (there is no base balance for those at all). The quote leg lives in
// desk.Market itself — a Futures desk's quote collateral must be funded
// directly into the engine's FUTURES pool, or its own orders (which
// reserve against FUTURES) find it empty forever (the bug this function
// closes — see the matching-engine /internal/ledger/sync handler's doc
// comment and Dex-Backend's ReleaseLocksForMarket doc comment for the full
// story).
func legMarket(desk *models.MarketMaker, leg string) string {
	if leg == "base" {
		return string(models.Spot)
	}
	return string(desk.Market)
}

// Deposit records an admin-attested capital add to one leg (leg: "base" or
// "quote") of a desk. It credits the MM wallet's real Dex-Backend Postgres
// balance for that specific asset (the authoritative balance the engine risk-
// locks orders against), mirrors the credit into the engine's in-memory
// ledger, bumps that leg's tracked amount with an audit row, and — for the
// quote leg only — syncs the bot's investment budget (the strategy's bid-side
// notional; the base leg has no equivalent single number, it's tracked
// directly as inventory). The backend credit runs first; each later step
// compensates the prior on failure so the invariant holds.
func (s *Service) Deposit(ctx context.Context, deskID, leg string, amount decimal.Decimal, adminID, note string) (*models.MarketMaker, error) {
	desk, err := s.store.GetMM(ctx, deskID)
	if err != nil {
		return nil, err
	}
	if err := models.RequireNativeFuturesBotAuthority(desk.Market); err != nil {
		return nil, err
	}
	if !amount.IsPositive() {
		return nil, fmt.Errorf("amount must be positive")
	}
	asset, err := legAsset(desk, leg)
	if err != nil {
		return nil, err
	}
	market := legMarket(desk, leg)
	// Idempotent: covers desks provisioned before the users row existed.
	if err := s.backend.EnsureUser(ctx, desk.WalletAddress); err != nil {
		return nil, fmt.Errorf("ensure backend user: %w", err)
	}
	if err := s.backend.CreditBalance(ctx, desk.WalletAddress, market, asset, amount); err != nil {
		return nil, fmt.Errorf("backend credit: %w", err)
	}
	if err := s.engine.LedgerSync(ctx, desk.WalletAddress, market, asset, amount.String(), "credit"); err != nil {
		_ = s.backend.CreditBalance(ctx, desk.WalletAddress, market, asset, amount.Neg())
		return nil, fmt.Errorf("engine credit: %w", err)
	}
	next, err := s.store.Fund(ctx, deskID, leg, "deposit", amount, decimal.Zero, adminID, note)
	if err != nil {
		// Credited both ledgers already; compensate so neither drifts above the
		// DB source of truth.
		_ = s.engine.LedgerSync(ctx, desk.WalletAddress, market, asset, amount.String(), "debit")
		_ = s.backend.CreditBalance(ctx, desk.WalletAddress, market, asset, amount.Neg())
		return nil, err
	}
	if leg == "quote" {
		_ = s.store.UpdateInvestment(ctx, desk.BotID, next.String())
		desk.QuoteAmount = next.String()
	} else {
		desk.BaseAmount = next.String()
	}
	return desk, nil
}

// Withdraw records an admin-attested capital removal from one leg ("base" or
// "quote") of a desk. It reads that leg's available (unreserved) balance from
// the engine and refuses to pull capital that is locked behind resting
// quotes, then debits the ledger and lowers that leg's tracked amount with an
// audit row.
func (s *Service) Withdraw(ctx context.Context, deskID, leg string, amount decimal.Decimal, adminID, note string) (*models.MarketMaker, error) {
	desk, err := s.store.GetMM(ctx, deskID)
	if err != nil {
		return nil, err
	}
	if err := models.RequireNativeFuturesBotAuthority(desk.Market); err != nil {
		return nil, err
	}
	if !amount.IsPositive() {
		return nil, fmt.Errorf("amount must be positive")
	}
	asset, err := legAsset(desk, leg)
	if err != nil {
		return nil, err
	}
	market := legMarket(desk, leg)
	bal, err := s.engine.Balance(ctx, desk.WalletAddress, market, asset)
	if err != nil {
		return nil, fmt.Errorf("engine balance: %w", err)
	}
	// floor = allocated - available: the reserved portion the withdraw must not
	// breach. Fund() rejects if (allocated - amount) < floor, i.e. amount >
	// available.
	cur := desk.QuoteAmount
	if leg == "base" {
		cur = desk.BaseAmount
	}
	alloc, _ := decimal.NewFromString(cur)
	floor := alloc.Sub(bal.Available)
	next, err := s.store.Fund(ctx, deskID, leg, "withdraw", amount, floor, adminID, note)
	if err != nil {
		return nil, err
	}
	if err := s.engine.LedgerSync(ctx, desk.WalletAddress, market, asset, amount.String(), "debit"); err != nil {
		// DB already lowered; restore it so it doesn't sink below the ledger.
		_, _ = s.store.Fund(ctx, deskID, leg, "deposit", amount, decimal.Zero, adminID, "revert: engine debit failed")
		return nil, fmt.Errorf("engine debit: %w", err)
	}
	if err := s.backend.CreditBalance(ctx, desk.WalletAddress, market, asset, amount.Neg()); err != nil {
		// Engine debited and DB lowered; roll both back so all three agree.
		_ = s.engine.LedgerSync(ctx, desk.WalletAddress, market, asset, amount.String(), "credit")
		_, _ = s.store.Fund(ctx, deskID, leg, "deposit", amount, decimal.Zero, adminID, "revert: backend debit failed")
		return nil, fmt.Errorf("backend debit: %w", err)
	}
	if leg == "quote" {
		_ = s.store.UpdateInvestment(ctx, desk.BotID, next.String())
		desk.QuoteAmount = next.String()
	} else {
		desk.BaseAmount = next.String()
	}
	return desk, nil
}

// SetEnabled starts or stops a desk's quoting. Enabling starts the underlying
// bot; disabling stops it (cancelling resting quotes).
func (s *Service) SetEnabled(ctx context.Context, deskID string, enabled bool) error {
	desk, err := s.store.GetMM(ctx, deskID)
	if err != nil {
		return err
	}
	if err := models.RequireNativeFuturesBotAuthority(desk.Market); err != nil {
		return err
	}
	if enabled {
		// A desk may be enabled after funding without a process restart.
		// Reconcile the engine ledger against whatever base/quote it was
		// actually funded with first — just this desk (see recreditDesk's
		// doc comment: a fleet-wide Recredit here made enabling one desk do
		// O(desk count) network round-trips and could hang the request for
		// tens of seconds on a platform with many desks).
		if err := s.recreditDesk(ctx, desk); err != nil {
			return fmt.Errorf("reconcile desk balances: %w", err)
		}
		if err := s.manager.Start(ctx, desk.BotID); err != nil {
			return err
		}
	} else {
		if err := s.manager.Stop(ctx, desk.BotID); err != nil {
			return err
		}
	}
	return s.store.SetMMEnabled(ctx, deskID, enabled)
}

// Delete tears down a desk: it stops the bot if running, withdraws any residual
// ledger balance so the engine doesn't hold orphaned funds, then removes the
// desk and its underlying bot. Funding-ledger audit rows are retained.
func (s *Service) Delete(ctx context.Context, deskID string) error {
	desk, err := s.store.GetMM(ctx, deskID)
	if err != nil {
		return err
	}
	if err := models.RequireNativeFuturesBotAuthority(desk.Market); err != nil {
		return err
	}
	if s.manager.IsRunning(desk.BotID) {
		if err := s.manager.Stop(ctx, desk.BotID); err != nil {
			return fmt.Errorf("stop desk: %w", err)
		}
	}
	// Reclaim the wallet fully: debit the engine mirror by each leg's funded
	// amount and zero the authoritative Postgres balance (including any locks
	// orphaned by an engine restart), so the wallet id can be safely reused by
	// a future desk without inheriting a ghost balance.
	if amt, aerr := decimal.NewFromString(desk.QuoteAmount); aerr == nil && amt.IsPositive() {
		_ = s.engine.LedgerSync(ctx, desk.WalletAddress, string(desk.Market), collateralAsset(desk.Market), amt.String(), "debit")
	}
	_ = s.backend.ResetBalance(ctx, desk.WalletAddress, string(desk.Market), collateralAsset(desk.Market))
	// Base-leg teardown is SPOT-only, for the same reason Recredit skips it:
	// a futures desk never held the base asset, and for a non-crypto perp that
	// ticker isn't a Dex-Backend balance column at all.
	if desk.Market == models.Spot {
		if amt, aerr := decimal.NewFromString(desk.BaseAmount); aerr == nil && amt.IsPositive() {
			_ = s.engine.LedgerSync(ctx, desk.WalletAddress, string(models.Spot), desk.Base, amt.String(), "debit")
		}
		_ = s.backend.ResetBalance(ctx, desk.WalletAddress, string(models.Spot), desk.Base)
	}
	if err := s.store.DeleteMM(ctx, deskID); err != nil {
		return err
	}
	return s.store.Delete(ctx, desk.BotID)
}

// SetAllEnabled starts or stops every desk. It applies to each desk in turn and
// returns the first error, having still attempted the rest.
func (s *Service) SetAllEnabled(ctx context.Context, enabled bool) error {
	desks, err := s.store.ListMM(ctx)
	if err != nil {
		return err
	}
	var firstErr error
	for i := range desks {
		if err := s.SetEnabled(ctx, desks[i].ID, enabled); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// UpdateConfig retunes a desk's strategy params (spread, levels, etc.). The new
// config is validated by building the strategy before it is saved. If the desk
// is running, it is restarted so the new params take effect immediately.
func (s *Service) UpdateConfig(ctx context.Context, deskID string, config map[string]string) (*models.MarketMaker, error) {
	desk, err := s.store.GetMM(ctx, deskID)
	if err != nil {
		return nil, err
	}
	if err := models.RequireNativeFuturesBotAuthority(desk.Market); err != nil {
		return nil, err
	}
	bot, err := s.store.Get(ctx, desk.BotID)
	if err != nil {
		return nil, err
	}
	// Merge onto existing config so a partial update doesn't drop keys. symbol is
	// fixed at create time; investment is driven by Deposit/Withdraw (it equals
	// quote_amount), so neither can be retuned here.
	if bot.Config == nil {
		bot.Config = map[string]string{}
	}
	for k, v := range config {
		if k == "symbol" || k == "investment" || strings.HasPrefix(k, "_") || v == "" {
			continue
		}
		bot.Config[k] = v
	}
	if _, err := strategy.Build(bot); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	if err := s.store.UpdateConfig(ctx, desk.BotID, bot.Config); err != nil {
		return nil, err
	}
	if s.manager.IsRunning(desk.BotID) {
		if err := s.manager.Stop(ctx, desk.BotID); err != nil {
			return nil, err
		}
		if err := s.manager.Start(ctx, desk.BotID); err != nil {
			return nil, err
		}
	}
	return desk, nil
}

// OpenOrders returns the desk wallet's resting orders from the engine, for the
// admin detail view.
func (s *Service) OpenOrders(ctx context.Context, deskID string) ([]engine.OpenOrder, error) {
	desk, err := s.store.GetMM(ctx, deskID)
	if err != nil {
		return nil, err
	}
	return s.engine.OpenOrders(ctx, desk.WalletAddress)
}

// Recredit clears restart-orphaned locks and re-syncs the bot's investment
// budget after a restart. It does NOT touch either leg's actual balance in
// the engine or the backend.
//
// Two things matter here:
//
//  1. base_amount/quote_amount on the market_makers row are the desk's
//     FUNDING record (what Deposit/Withdraw moved), not a live balance —
//     Dex-Backend's Postgres user_balances is the one authoritative balance
//     (see package doc, and backend.Client's doc comment). Once real fills
//     or locks have touched a desk's wallet, its actual balance can and will
//     differ from base_amount/quote_amount (e.g. a filled sell nets out
//     slightly less base than was funded). Recredit must never push
//     base_amount/quote_amount into the engine ledger as if it were the
//     truth — that would silently overwrite a correct, drifted balance with
//     a stale funding figure and hand the strategy a wrong BaseHeld. The
//     engine's own startup backfill (see matching-engine's Backfill call,
//     which reads directly from the same Postgres row) already primes the
//     in-memory ledger correctly; Recredit's job ends at investment sync.
//
//  2. The matching engine's restart wipes its own live order book, but the
//     durable Postgres `locked` column (what ReplaceLocksFor/LockBalance
//     guard against) is never told the book is gone — nothing calls
//     /internal/balance/release-locks on the engine's behalf. So a desk that
//     had its full inventory locked behind resting quotes before the restart
//     comes back with `locked` still pinned at (or right at) its total
//     balance, leaving zero room for ANY new lock — every requote after a
//     restart then fails "insufficient balance to lock" forever, even though
//     nothing is actually reserved any more (the orders backing that lock no
//     longer exist). ReleaseLocks clears exactly that stale hold, for both
//     legs, before quoting resumes.
func (s *Service) Recredit(ctx context.Context) error {
	desks, err := s.store.ListMM(ctx)
	if err != nil {
		return err
	}
	for i := range desks {
		if models.RequireNativeFuturesBotAuthority(desks[i].Market) != nil {
			// Do not release pooled locks or resync balances for held Futures
			// desks on boot. Independent native recovery is required.
			slog.Warn("startup: Futures desk recredit held pending native authority", "desk", desks[i].ID)
			continue
		}
		if err := s.recreditDesk(ctx, &desks[i]); err != nil {
			return err
		}
	}
	return nil
}

// recreditDesk does the reconcile work for exactly one desk. Split out of
// Recredit so SetEnabled can reconcile just the desk being toggled instead of
// every desk on the platform: SetEnabled used to call the fleet-wide Recredit
// above on every single enable, meaning enabling one desk did up to 2
// sequential HTTP round-trips to Dex-Backend PER DESK on the platform (34+
// calls at 17 desks) before that one desk could start — under any real desk
// count this either times out the request or, when several enables land
// close together, serializes them behind each other's full fleet sweep badly
// enough to make the API hang for tens of seconds with no response at all.
// Recredit itself is kept for the one place a fleet-wide sweep is actually
// correct: process boot, where every desk's locks need releasing at once
// after a matching-engine restart wiped its in-memory reservations.
func (s *Service) recreditDesk(ctx context.Context, desk *models.MarketMaker) error {
	if err := models.RequireNativeFuturesBotAuthority(desk.Market); err != nil {
		return err
	}
	quoteAsset := collateralAsset(desk.Market)
	// A desk can outlive its users row: the DB may have been restored/cleared
	// (see Dex-Backend's clear-chain-data, recover-db.sh), or a cleanup pass
	// removed it, while the market_makers/bots rows survived. Every call below
	// — release-locks, available, resync — writes or reads that id against
	// user_balances, whose foreign key requires the users row, so a missing one
	// made enabling the desk fail with a bare SQLSTATE 23503 on
	// user_balances_reordered_user_id_fkey and no indication of the cause.
	// Create and Deposit already provision it; do it here too so a desk can be
	// enabled without having been re-funded first. Idempotent.
	if err := s.backend.EnsureUser(ctx, desk.WalletAddress); err != nil {
		return fmt.Errorf("ensure backend user: %w", err)
	}
	if err := s.backend.ReleaseLocks(ctx, desk.WalletAddress, string(desk.Market), quoteAsset); err != nil {
		return fmt.Errorf("release stale quote locks for %s: %w", desk.ID, err)
	}
	// Only a SPOT desk holds the base asset; a futures desk margins
	// entirely in the quote currency and has no base balance to have
	// locked. Its Base is the contract's underlying ticker (e.g. "GOLD",
	// "AAPL.us"), which isn't a balance column in Dex-Backend at all — asking
	// it to release locks there fails "unsupported asset".
	if desk.Market == models.Spot {
		if err := s.backend.ReleaseLocks(ctx, desk.WalletAddress, string(models.Spot), desk.Base); err != nil {
			return fmt.Errorf("release stale base locks for %s: %w", desk.ID, err)
		}
	}
	// ReleaseLocks above only clears Postgres's locked column — it never
	// touches the matching engine's in-memory ledger, which is what the MM
	// strategy's own reservation checks and requotes actually run against.
	// The engine's balance for this wallet was last set at ENGINE process
	// boot (the startup backfill computes total - locked at that moment;
	// see AllNonzeroBalances's doc comment in Dex-Backend), so it stays
	// stuck at whatever it was then — even after this call frees up real
	// capital in Postgres — until the engine itself restarts again. A desk
	// enabled after that point (or toggled off/on, as an admin naturally
	// does to apply a config change) kept quoting against a phantom-low
	// balance forever: real capital sat unlocked in Postgres while every
	// requote failed "insufficient <asset>" against the engine's stale
	// figure, and each failed requote's own funding math made the reported
	// "required" amount look like it kept growing across restarts, when
	// what was actually happening was ReleaseLocks correctly freeing more
	// each time while the engine-side balance never moved to match.
	//
	// Resync to Postgres's TRUE available balance (via AvailableBalance),
	// not to desk.QuoteAmount/BaseAmount: those track admin deposits and
	// withdrawals only, never trading P&L, so a desk running for a while
	// can have a real balance below (realized losses) or above (realized
	// gains) its originally-funded figure. Trusting QuoteAmount here set
	// the engine's balance to a number Postgres itself could not back —
	// the very next requote's own lock request against Postgres then failed
	// "insufficient <asset> balance to lock" for EVERY desk, not just the
	// underfunded ones, since it demanded more than genuinely exists.
	//
	// Best-effort, not fatal: this adds 2-4 extra Dex-Backend round-trips
	// per desk on top of ReleaseLocks above, and under real infra latency
	// (a slow/contended Aiven Postgres — observed directly: a single lock
	// round-trip took 9-11s at one point) doing this for many desks at once
	// (e.g. every desk on process boot, via StartAll) can queue badly enough
	// to make every desk's startup time out, which is worse than the stale
	// balance this exists to fix. A failure here is logged and skipped
	// rather than aborting SetEnabled/Start — the desk still starts, at
	// worst with the same staleness that existed before this resync was
	// added, which is the pre-existing (imperfect but working) behavior.
	if avail, err := s.backend.AvailableBalance(ctx, desk.WalletAddress, string(desk.Market), quoteAsset); err == nil {
		if err := s.resyncEngineBalance(ctx, desk.WalletAddress, string(desk.Market), quoteAsset, avail); err != nil {
			slog.Warn("resync engine quote balance failed; desk starting with possibly-stale balance", "desk", desk.ID, "error", err)
		}
	} else {
		slog.Warn("read true quote balance failed; desk starting with possibly-stale balance", "desk", desk.ID, "error", err)
	}
	if desk.Market == models.Spot {
		if avail, err := s.backend.AvailableBalance(ctx, desk.WalletAddress, string(models.Spot), desk.Base); err == nil {
			if err := s.resyncEngineBalance(ctx, desk.WalletAddress, string(models.Spot), desk.Base, avail); err != nil {
				slog.Warn("resync engine base balance failed; desk starting with possibly-stale balance", "desk", desk.ID, "error", err)
			}
		} else {
			slog.Warn("read true base balance failed; desk starting with possibly-stale balance", "desk", desk.ID, "error", err)
		}
	}
	// investment (the strategy's bid-side quote budget) is the one field
	// legitimately re-derived from quote_amount on every restart — it's
	// strategy config, not a balance, and always meant to track the
	// desk's currently-funded quote leg.
	if quoteAmt, err := decimal.NewFromString(desk.QuoteAmount); err == nil {
		if err := s.store.UpdateInvestment(ctx, desk.BotID, quoteAmt.String()); err != nil {
			return fmt.Errorf("sync bot investment for %s: %w", desk.ID, err)
		}
	}
	return nil
}

// resyncEngineBalance brings the engine's in-memory balance for wallet/asset
// up (or down) to target (Postgres's true available balance for that leg,
// per AvailableBalance) by crediting/debiting exactly the difference.
func (s *Service) resyncEngineBalance(ctx context.Context, wallet, market, asset string, target decimal.Decimal) error {
	current, err := s.engine.Balance(ctx, wallet, market, asset)
	if err != nil {
		return fmt.Errorf("read engine balance: %w", err)
	}
	delta := target.Sub(current.Balance)
	if delta.IsZero() {
		return nil
	}
	if delta.IsPositive() {
		return s.engine.LedgerSync(ctx, wallet, market, asset, delta.String(), "credit")
	}
	return s.engine.LedgerSync(ctx, wallet, market, asset, delta.Neg().String(), "debit")
}
