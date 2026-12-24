package models

import (
	"errors"
	"testing"
)

func TestNativeFuturesBotAuthorityBoundary(t *testing.T) {
	for _, market := range []Market{Futures, "futures", " FUTURES "} {
		if !errors.Is(RequireNativeFuturesBotAuthority(market), ErrNativeFuturesBotRequired) {
			t.Fatalf("Futures market %q escaped the hold", market)
		}
	}
	for _, market := range []Market{Spot, Options} {
		if err := RequireNativeFuturesBotAuthority(market); err != nil {
			t.Fatalf("existing %s path changed: %v", market, err)
		}
	}
}
