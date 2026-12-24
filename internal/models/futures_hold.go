package models

import (
	"errors"
	"strings"
)

// ErrNativeFuturesBotRequired is a nonretryable hold, not a successful stop.
// The legacy clients cannot prove a native bot's writer authority, wallet
// reservation, durable operation receipt, or exact order-version cancellation.
var ErrNativeFuturesBotRequired = errors.New("futures bot execution held: native V2 bot authority and lifecycle receipts required")

// RequireNativeFuturesBotAuthority fences unsupported Futures effects while
// leaving the existing Spot and Options paths unchanged. There is no config
// override: only a reviewed native contract can replace this boundary.
func RequireNativeFuturesBotAuthority(market Market) error {
	if strings.EqualFold(strings.TrimSpace(string(market)), string(Futures)) {
		return ErrNativeFuturesBotRequired
	}
	return nil
}
