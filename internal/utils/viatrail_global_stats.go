package utils

import (
	"sync/atomic"
	"time"
)

// VIATRAIL: process-global QUIC counters aggregated across every active
// connection in this binary. Internal packages (ackhandler, congestion,
// utils itself for RTT) increment these alongside their per-connection
// counters, so external code can read a single number without iterating
// connections.
//
// Used by the application to log live QUIC health alongside other download
// telemetry: high lost-rate or rising RTT distinguishes "network is bad"
// from "server is slow at responding". Companion to ViatrailPNRetryStats
// (which lives in the top-level package quic, since the unpack site is
// there).
//
// Counters are monotonic process-wide. Resetting requires a process
// restart. That's fine — they're for diagnosing live behaviour, not
// per-job tallies.
//
// Remove this file once we've ditched the workaround infrastructure
// around cloudflare/quiche#2448 and the related Android UDP issues.
var (
	viatrailGlobalPacketsSent     atomic.Uint64
	viatrailGlobalPacketsReceived atomic.Uint64
	viatrailGlobalPacketsLost     atomic.Uint64
	viatrailGlobalBytesSent       atomic.Uint64
	viatrailGlobalBytesReceived   atomic.Uint64
	viatrailGlobalBytesLost       atomic.Uint64

	// Latest RTT sample observed across any connection. Stored as
	// nanoseconds so a single atomic.Int64 covers it. Read in conjunction
	// with the packet counters: if RTT is high AND lost-rate is low,
	// network is slow but stable; if both are climbing, packet loss is
	// the cause.
	viatrailLatestRTTNanos atomic.Int64

	// Minimum RTT observed since process start. Useful as a baseline:
	// `latest - min` shows how much the current path is degraded vs.
	// the best the path has ever been on this run.
	viatrailMinRTTNanos atomic.Int64
)

// Bytes and packet counts are incremented at separate sites in the
// per-connection counter path, so the global helpers split too.

// ViatrailIncPacketsSent counts one outbound packet of `size` bytes.
// Counts retransmissions — same semantics as the per-conn counter.
func ViatrailIncPacketsSent(size uint64) {
	viatrailGlobalPacketsSent.Add(1)
	viatrailGlobalBytesSent.Add(size)
}

// ViatrailIncPacketsReceived counts one inbound packet (bytes added
// separately via ViatrailIncPacketsReceivedBytes — they're tracked at
// different sites in the handler).
func ViatrailIncPacketsReceived() {
	viatrailGlobalPacketsReceived.Add(1)
}

// ViatrailIncPacketsReceivedBytes adds `n` bytes to the global received
// counter without bumping the packet count. Pairs with
// ViatrailIncPacketsReceived from a different ack-handler site.
func ViatrailIncPacketsReceivedBytes(n uint64) {
	viatrailGlobalBytesReceived.Add(n)
}

// ViatrailIncPacketsLost counts one packet of `size` bytes declared
// lost. Not strictly monotonic per-conn (a "lost" packet can later be
// received) but the global counter ignores that nuance.
func ViatrailIncPacketsLost(size uint64) {
	viatrailGlobalPacketsLost.Add(1)
	viatrailGlobalBytesLost.Add(size)
}

// ViatrailUpdateRTT is called from RTTStats.UpdateRTT on every sample.
// Stores the latest sample globally and bumps the running minimum.
func ViatrailUpdateRTT(latestNanos int64) {
	viatrailLatestRTTNanos.Store(latestNanos)
	for {
		cur := viatrailMinRTTNanos.Load()
		if cur != 0 && cur <= latestNanos {
			return
		}
		if viatrailMinRTTNanos.CompareAndSwap(cur, latestNanos) {
			return
		}
	}
}

// ViatrailGlobalStatsSnapshot is the public wire shape returned by
// ViatrailGlobalStats. Field names match the per-connection ConnectionStats
// type so log lines read consistently across the two.
type ViatrailGlobalStatsSnapshot struct {
	PacketsSent     uint64
	PacketsReceived uint64
	PacketsLost     uint64
	BytesSent       uint64
	BytesReceived   uint64
	BytesLost       uint64

	LatestRTT time.Duration
	MinRTT    time.Duration
}

// ViatrailGlobalStats returns a snapshot of every counter at once. Each
// load is atomic but the snapshot is not — counter values may have
// advanced between loads. Fine for telemetry; not fine for invariant
// proofs.
func ViatrailGlobalStats() ViatrailGlobalStatsSnapshot {
	return ViatrailGlobalStatsSnapshot{
		PacketsSent:     viatrailGlobalPacketsSent.Load(),
		PacketsReceived: viatrailGlobalPacketsReceived.Load(),
		PacketsLost:     viatrailGlobalPacketsLost.Load(),
		BytesSent:       viatrailGlobalBytesSent.Load(),
		BytesReceived:   viatrailGlobalBytesReceived.Load(),
		BytesLost:       viatrailGlobalBytesLost.Load(),
		LatestRTT:       time.Duration(viatrailLatestRTTNanos.Load()),
		MinRTT:          time.Duration(viatrailMinRTTNanos.Load()),
	}
}
