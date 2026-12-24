package store

import (
	"testing"
	"time"

	"github.com/dex/bots/internal/models"
)

func TestFreshFuturesDraftGate(t *testing.T) {
	b := models.Bot{Market: models.Futures, Status: models.StatusDraft}
	if !freshFuturesDraft(&b) {
		t.Fatal("fresh draft rejected")
	}
	now := time.Now()
	for _, edit := range []func(*models.Bot){
		func(b *models.Bot) { b.Status = models.StatusError },
		func(b *models.Bot) { b.Status = models.StatusStopped },
		func(b *models.Bot) { b.StartedAt = &now },
		func(b *models.Bot) { b.StoppedAt = &now },
		func(b *models.Bot) { b.Error = "prior unresolved state" },
		func(b *models.Bot) { b.Market = models.Spot },
	} {
		v := b
		edit(&v)
		if freshFuturesDraft(&v) {
			t.Fatal("prior or ambiguous lifecycle treated as new draft")
		}
	}
}
