package hscontrol

import (
	"context"
	"testing"

	"github.com/juanfont/headscale/hscontrol/mapper"
)

// SetServerURLForTest updates the server URL in the configuration.
// This is needed for test servers where the URL is not known until
// the HTTP test server starts.
// It panics when called outside of tests.
func (h *Headscale) SetServerURLForTest(tb testing.TB, url string) {
	tb.Helper()

	h.cfg.ServerURL = url
}

// StartBatcherForTest initialises and starts the map response batcher.
// It registers a cleanup function on tb to stop the batcher and wait for map sessions.
// It panics when called outside of tests.
func (h *Headscale) StartBatcherForTest(tb testing.TB) {
	tb.Helper()

	h.mapBatcher = mapper.NewBatcherAndMapper(h.cfg, h.state)
	h.mapBatcher.Start()
	tb.Cleanup(func() {
		h.mapBatcher.Close()
		h.clientStreams.closeAndWait(context.Background())
	})
}

// StartEphemeralGCForTest starts the ephemeral node garbage collector as
// [Headscale.Serve] does. It registers a cleanup function on tb to stop the
// collector.
func (h *Headscale) StartEphemeralGCForTest(tb testing.TB) {
	tb.Helper()

	h.startEphemeralGC()

	tb.Cleanup(func() { h.ephemeralGC.Close() })
}
