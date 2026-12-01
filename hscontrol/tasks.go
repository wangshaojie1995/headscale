package hscontrol

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v5"
	"github.com/juanfont/headscale/hscontrol/derp"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/rs/zerolog/log"
	"tailscale.com/tailcfg"
)

func (h *Headscale) scheduledTasks(ctx context.Context) {
	expireTicker := time.NewTicker(updateInterval)
	defer expireTicker.Stop()

	lastExpiryCheck := time.Unix(0, 0)

	var refreshes sync.WaitGroup
	defer refreshes.Wait()

	if h.cfg.DERP.AutoUpdate && h.cfg.DERP.UpdateFrequency != 0 {
		// A refresh retries for minutes when a source is unreachable; the
		// tasks below must not wait for it.
		refreshes.Go(func() { h.refreshDERPMap(ctx) })
	}

	var extraRecordsUpdate <-chan []tailcfg.DNSRecord
	if h.extraRecordMan != nil {
		extraRecordsUpdate = h.extraRecordMan.UpdateCh()
	}

	var (
		haProber     *state.HAHealthProber
		haHealthChan <-chan time.Time
	)
	if h.cfg.Node.Routes.HA.ProbeInterval > 0 {
		haProber = state.NewHAHealthProber(
			h.state,
			h.cfg.Node.Routes.HA,
			h.cfg.ServerURL,
			h.mapBatcher.IsConnected,
		)

		haTicker := time.NewTicker(h.cfg.Node.Routes.HA.ProbeInterval)
		defer haTicker.Stop()

		haHealthChan = haTicker.C

		log.Info().
			Dur("interval", h.cfg.Node.Routes.HA.ProbeInterval).
			Dur("timeout", h.cfg.Node.Routes.HA.ProbeTimeout).
			Msg("HA subnet router health probing enabled")
	}

	var revokedKeyGCChan <-chan time.Time

	if h.cfg.PreAuthKeys.RevokedRetention > 0 {
		revokedKeyTicker := time.NewTicker(time.Hour)
		defer revokedKeyTicker.Stop()

		revokedKeyGCChan = revokedKeyTicker.C
	}

	// OAuth access tokens are short-lived (1h) and re-minted on demand; reap
	// expired rows hourly so the table stays bounded.
	accessTokenTicker := time.NewTicker(time.Hour)
	defer accessTokenTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info().Caller().Msg("scheduled task worker is shutting down.")
			return

		case <-revokedKeyGCChan:
			cutoff := time.Now().Add(-h.cfg.PreAuthKeys.RevokedRetention)

			reaped, err := h.state.DestroyRevokedPreAuthKeysBefore(cutoff)
			if err != nil {
				log.Error().Err(err).Msg("reaping revoked pre-auth keys")
			} else if reaped > 0 {
				log.Info().Int("count", reaped).Msg("reaped revoked pre-auth keys")
			}

			reapedClients, err := h.state.DestroyRevokedOAuthClientsBefore(cutoff)
			if err != nil {
				log.Error().Err(err).Msg("reaping revoked oauth clients")
			} else if reapedClients > 0 {
				log.Info().Int64("count", reapedClients).Msg("reaped revoked oauth clients")
			}

		case <-accessTokenTicker.C:
			reaped, err := h.state.DeleteExpiredAccessTokens(time.Now())
			if err != nil {
				log.Error().Err(err).Msg("reaping expired oauth access tokens")
			} else if reaped > 0 {
				log.Debug().Int64("count", reaped).Msg("reaped expired oauth access tokens")
			}

		case <-expireTicker.C:
			var (
				expiredNodeChanges []change.Change
				changed            bool
			)

			lastExpiryCheck, expiredNodeChanges, changed = h.state.ExpireExpiredNodes(lastExpiryCheck)

			if changed {
				log.Trace().Interface("changes", expiredNodeChanges).Msgf("expiring nodes")

				// Send the changes directly since they're already in the new format
				for _, nodeChange := range expiredNodeChanges {
					h.Change(nodeChange)
				}
			}

		case records, ok := <-extraRecordsUpdate:
			if !ok {
				continue
			}

			h.cfg.SetExtraRecords(records)
			h.state.WarnNodesHoldingExtraRecords()

			h.Change(change.ExtraRecords())

		case <-haHealthChan:
			haProber.ProbeOnce(ctx, h.Change)
		}
	}
}

// refreshDERPMap reloads the DERP map every derp.update_frequency until
// ctx ends.
func (h *Headscale) refreshDERPMap(ctx context.Context) {
	ticker := time.NewTicker(h.cfg.DERP.UpdateFrequency)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		// select picks either when both are ready; Serve waits for this
		// goroutine, so a cancelled refresh must not start another fetch.
		if ctx.Err() != nil {
			return
		}

		log.Info().Msg("fetching DERPMap updates")

		derpMap, err := backoff.Retry(ctx, func() (*tailcfg.DERPMap, error) {
			derpMap, err := derp.GetDERPMap(ctx, h.cfg.DERP, h.cfg.DERPShuffleSeed())
			if err != nil {
				return nil, err
			}

			err = h.addEmbeddedRegion(derpMap) //nolint:contextcheck // only a debug DNS lookup uses a context
			if err != nil {
				return nil, err
			}

			return derpMap, nil
		}, backoff.WithBackOff(backoff.NewExponentialBackOff()))
		if err != nil {
			log.Error().Err(err).Msg("failed to build new DERPMap, retrying later")
			continue
		}

		h.state.SetDERPMap(derpMap)

		h.Change(change.DERPMap())
	}
}

// loadInitialDERPMap sets the DERP map Serve starts with. It starts on the
// sources that loaded; only a map with no region at all, after the embedded
// region and the policy's derpMap, is fatal.
func (h *Headscale) loadInitialDERPMap(ctx context.Context) error {
	derpMap, derpErr := derp.GetDERPMap(ctx, h.cfg.DERP, h.cfg.DERPShuffleSeed())
	if derpErr != nil {
		log.Warn().Err(derpErr).Msg("skipping DERP map sources that failed to load")
	}

	err := h.addEmbeddedRegion(derpMap) //nolint:contextcheck // only a debug DNS lookup uses a context
	if err != nil {
		return err
	}

	h.state.SetDERPMap(derpMap)

	if h.state.DERPMap().Regions().Len() == 0 {
		return errors.Join(errEmptyInitialDERPMap, derpErr)
	}

	return nil
}

// addEmbeddedRegion adds the embedded DERP server's region to derpMap when
// the config asks for it.
func (h *Headscale) addEmbeddedRegion(derpMap *tailcfg.DERPMap) error {
	if !h.cfg.DERP.Server.Enabled || !h.cfg.DERP.Server.AutomaticallyAddEmbeddedDerpRegion {
		return nil
	}

	region, err := h.DERPServer.GenerateRegion()
	if err != nil {
		return fmt.Errorf("generating embedded DERP region: %w", err)
	}

	derpMap.Regions[region.RegionID] = &region

	return nil
}
