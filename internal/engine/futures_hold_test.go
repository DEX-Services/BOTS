package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/dex/bots/internal/models"
	"github.com/shopspring/decimal"
)

// A nil receiver ensures that no transport, secret access, or other legacy
// client operation can occur before the Futures authority refusal.
func TestFuturesLegacyMutationsRefuseBeforeTransport(t *testing.T) {
	ctx := context.Background()
	var c *Client
	for _, market := range []string{"FUTURES", "futures", " FUTURES "} {
		t.Run(market, func(t *testing.T) {
			one := decimal.NewFromInt(1)
			_, submit := c.SubmitOrder(ctx, "synthetic", "BTC-BI2XUSD", market, "BUY", "LIMIT", one, one, 1, "ISOLATED")
			_, cancel := c.CancelOrder(ctx, "synthetic", "BTC-BI2XUSD", market, "synthetic-order")
			_, replace := c.ReplaceMarketMakerLadder(ctx, "synthetic", "BTC-BI2XUSD", market, one, 1, nil)
			_, clear := c.ClearMarketMakerLadder(ctx, "synthetic", "BTC-BI2XUSD", market)
			ledger := c.LedgerSync(ctx, "synthetic", market, "BI2XUSD", "1", "credit")
			for name, err := range map[string]error{"submit": submit, "cancel": cancel, "replace": replace, "clear": clear, "ledger": ledger} {
				if !errors.Is(err, models.ErrNativeFuturesBotRequired) {
					t.Fatalf("%s: expected native authority refusal, got %v", name, err)
				}
			}
		})
	}
}
