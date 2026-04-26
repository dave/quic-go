package quic

import (
	"fmt"
	"sync/atomic"

	"github.com/quic-go/quic-go/internal/handshake"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/qerr"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

type headerDecryptor interface {
	DecryptHeader(sample []byte, firstByte *byte, pnBytes []byte)
}

type headerParseError struct {
	err error
}

func (e *headerParseError) Unwrap() error {
	return e.err
}

func (e *headerParseError) Error() string {
	return e.err.Error()
}

type unpackedPacket struct {
	hdr             *wire.ExtendedHeader
	encryptionLevel protocol.EncryptionLevel
	data            []byte
}

// The packetUnpacker unpacks QUIC packets.
type packetUnpacker struct {
	cs handshake.CryptoSetup

	shortHdrConnIDLen int
}

var _ unpacker = &packetUnpacker{}

func newPacketUnpacker(cs handshake.CryptoSetup, shortHdrConnIDLen int) *packetUnpacker {
	return &packetUnpacker{
		cs:                cs,
		shortHdrConnIDLen: shortHdrConnIDLen,
	}
}

// UnpackLongHeader unpacks a Long Header packet.
// If the reserved bits are invalid, the error is wire.ErrInvalidReservedBits.
// If any other error occurred when parsing the header, the error is of type headerParseError.
// If decrypting the payload fails for any reason, the error is the error returned by the AEAD.
func (u *packetUnpacker) UnpackLongHeader(hdr *wire.Header, data []byte) (*unpackedPacket, error) {
	var encLevel protocol.EncryptionLevel
	var extHdr *wire.ExtendedHeader
	var decrypted []byte
	//nolint:exhaustive // Retry packets can't be unpacked.
	switch hdr.Type {
	case protocol.PacketTypeInitial:
		encLevel = protocol.EncryptionInitial
		opener, err := u.cs.GetInitialOpener()
		if err != nil {
			return nil, err
		}
		extHdr, decrypted, err = u.unpackLongHeaderPacket(opener, hdr, data)
		if err != nil {
			return nil, err
		}
	case protocol.PacketTypeHandshake:
		encLevel = protocol.EncryptionHandshake
		opener, err := u.cs.GetHandshakeOpener()
		if err != nil {
			return nil, err
		}
		extHdr, decrypted, err = u.unpackLongHeaderPacket(opener, hdr, data)
		if err != nil {
			return nil, err
		}
	case protocol.PacketType0RTT:
		encLevel = protocol.Encryption0RTT
		opener, err := u.cs.Get0RTTOpener()
		if err != nil {
			return nil, err
		}
		extHdr, decrypted, err = u.unpackLongHeaderPacket(opener, hdr, data)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown packet type: %s", hdr.Type)
	}

	if len(decrypted) == 0 {
		return nil, &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "empty packet",
		}
	}

	return &unpackedPacket{
		hdr:             extHdr,
		encryptionLevel: encLevel,
		data:            decrypted,
	}, nil
}

func (u *packetUnpacker) UnpackShortHeader(rcvTime monotime.Time, data []byte) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error) {
	opener, err := u.cs.Get1RTTOpener()
	if err != nil {
		return 0, 0, 0, nil, err
	}
	pn, pnLen, kp, decrypted, err := u.unpackShortHeaderPacket(opener, rcvTime, data)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	if len(decrypted) == 0 {
		return 0, 0, 0, nil, &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "empty packet",
		}
	}
	return pn, pnLen, kp, decrypted, nil
}

func (u *packetUnpacker) unpackLongHeaderPacket(opener handshake.LongHeaderOpener, hdr *wire.Header, data []byte) (*wire.ExtendedHeader, []byte, error) {
	extHdr, parseErr := u.unpackLongHeader(opener, hdr, data)
	// If the reserved bits are set incorrectly, we still need to continue unpacking.
	// This avoids a timing side-channel, which otherwise might allow an attacker
	// to gain information about the header encryption.
	if parseErr != nil && parseErr != wire.ErrInvalidReservedBits {
		return nil, nil, parseErr
	}
	extHdrLen := extHdr.ParsedLen()
	extHdr.PacketNumber = opener.DecodePacketNumber(extHdr.PacketNumber, extHdr.PacketNumberLen)
	decrypted, err := opener.Open(data[extHdrLen:extHdrLen], data[extHdrLen:], extHdr.PacketNumber, data[:extHdrLen])
	if err != nil {
		return nil, nil, err
	}
	if parseErr != nil {
		return nil, nil, parseErr
	}
	return extHdr, decrypted, nil
}

// viatrailMaxAlternatePNAttempts bounds the alternate-packet-number
// retry loop applied on top of the standard 1-RTT decrypt path.
//
// Background: a peer may emit a 1-byte truncated packet number (RFC 9000
// §17.1 permits this) that decodes ambiguously when the receiver
// observes more than 128 packets reordered. The DecodePacketNumber
// function picks one candidate, but the actual packet number can be
// off by ±256·k. The AEAD nonce is derived from the full packet
// number, so the receiver fails to decrypt an otherwise-good packet.
//
// Cloudflare quiche has this behaviour and it manifests as
// payload_decrypt_error on connections from quic-go to Cloudflare
// edges. We've filed cloudflare/quiche#2448 with the upstream fix
// (floor pkt_num_len at 2 bytes) but until that ships in the edge
// fleet we work around it here: on initial AEAD failure, retry with
// pn ± 256·k (or ± 65536·k for 2-byte truncation) for k=1..N. AEAD
// authentication is strong, so wrong candidates simply fail; only
// the genuinely-correct candidate produces valid plaintext. Cost is
// up to 2·N AEAD opens (~5µs each on AES-GCM) per genuinely-failed
// packet — negligible compared to the multi-second stalls the bug
// causes in production.
//
// Remove this entire workaround once the upstream quiche fix has
// rolled out across the relevant edge networks.
const viatrailMaxAlternatePNAttempts = 10

// viatrailPNRetryStats accumulates the outcome of the alternate-PN
// retry path so we can confirm the workaround is firing in production
// and quantify how often the bug actually triggers. Counters are
// exported via ViatrailPNRetryStats() for periodic logging.
var (
	viatrailRetryAttempted atomic.Uint64 // packets that reached the retry loop (initial Open failed)
	viatrailRetryRecovered atomic.Uint64 // packets the retry loop successfully decrypted
	viatrailRetryExhausted atomic.Uint64 // packets where every alternate candidate also failed
)

// ViatrailPNRetryStats returns a snapshot of the alternate-PN retry
// counters: (attempted, recovered, exhausted). Intended for periodic
// logging by the application — call it at probe stats intervals to
// confirm the workaround is firing and to spot trends. Removed once
// the upstream quiche fix is live.
func ViatrailPNRetryStats() (attempted, recovered, exhausted uint64) {
	return viatrailRetryAttempted.Load(), viatrailRetryRecovered.Load(), viatrailRetryExhausted.Load()
}

// ViatrailGlobalQuicStats re-exports the process-wide aggregator from
// internal/utils so callers can read it without importing internals.
// Used by the application's download log to surface live QUIC health
// (RTT, packet loss, bytes sent/received) alongside the pn-retry
// counters above. Same lifecycle: remove the whole infrastructure once
// the workarounds it informs are no longer needed.
func ViatrailGlobalQuicStats() utils.ViatrailGlobalStatsSnapshot {
	return utils.ViatrailGlobalStats()
}

func (u *packetUnpacker) unpackShortHeaderPacket(opener handshake.ShortHeaderOpener, rcvTime monotime.Time, data []byte) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error) {
	l, pn, pnLen, kp, parseErr := u.unpackShortHeader(opener, data)
	// If the reserved bits are set incorrectly, we still need to continue unpacking.
	// This avoids a timing side-channel, which otherwise might allow an attacker
	// to gain information about the header encryption.
	if parseErr != nil && parseErr != wire.ErrInvalidReservedBits {
		return 0, 0, 0, nil, &headerParseError{parseErr}
	}
	pn = opener.DecodePacketNumber(pn, pnLen)
	decrypted, err := opener.Open(data[l:l], data[l:], rcvTime, pn, kp, data[:l])
	if err == nil {
		return pn, pnLen, kp, decrypted, parseErr
	}

	// Decryption failed — could be a truncated-packet-number ambiguity
	// from a server that emits 1-byte truncation under packet reorder.
	// Retry with alternate candidates pn ± step·k. The step matches the
	// truncation range advertised in the header so we walk through the
	// neighbouring decode-window slots that the (potentially-too-narrow)
	// truncation is hiding.
	viatrailRetryAttempted.Add(1)
	step := protocol.PacketNumber(1) << (uint(pnLen) * 8)
	// Save the ciphertext before retry: opener.Open does in-place AEAD
	// decryption (dst and src share the same backing array), and a
	// failed Open may leave the src bytes in an indeterminate state.
	ciphertext := make([]byte, len(data)-l)
	copy(ciphertext, data[l:])
	aad := data[:l]
	for k := protocol.PacketNumber(1); k <= viatrailMaxAlternatePNAttempts; k++ {
		for _, sign := range [...]protocol.PacketNumber{1, -1} {
			candidate := pn + sign*k*step
			if candidate < 0 {
				continue
			}
			altDst := make([]byte, 0, len(ciphertext))
			ctCopy := make([]byte, len(ciphertext))
			copy(ctCopy, ciphertext)
			altDecrypted, altErr := opener.Open(altDst, ctCopy, rcvTime, candidate, kp, aad)
			if altErr == nil {
				viatrailRetryRecovered.Add(1)
				return candidate, pnLen, kp, altDecrypted, parseErr
			}
		}
	}
	viatrailRetryExhausted.Add(1)
	return 0, 0, 0, nil, err
}

func (u *packetUnpacker) unpackShortHeader(hd headerDecryptor, data []byte) (int, protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, error) {
	hdrLen := 1 /* first header byte */ + u.shortHdrConnIDLen
	if len(data) < hdrLen+4+16 {
		return 0, 0, 0, 0, fmt.Errorf("packet too small, expected at least 20 bytes after the header, got %d", len(data)-hdrLen)
	}
	origPNBytes := make([]byte, 4)
	copy(origPNBytes, data[hdrLen:hdrLen+4])
	// 2. decrypt the header, assuming a 4 byte packet number
	hd.DecryptHeader(
		data[hdrLen+4:hdrLen+4+16],
		&data[0],
		data[hdrLen:hdrLen+4],
	)
	// 3. parse the header (and learn the actual length of the packet number)
	l, pn, pnLen, kp, parseErr := wire.ParseShortHeader(data, u.shortHdrConnIDLen)
	if parseErr != nil && parseErr != wire.ErrInvalidReservedBits {
		return l, pn, pnLen, kp, parseErr
	}
	// 4. if the packet number is shorter than 4 bytes, replace the remaining bytes with the copy we saved earlier
	if pnLen != protocol.PacketNumberLen4 {
		copy(data[hdrLen+int(pnLen):hdrLen+4], origPNBytes[int(pnLen):])
	}
	return l, pn, pnLen, kp, parseErr
}

// The error is either nil, a wire.ErrInvalidReservedBits or of type headerParseError.
func (u *packetUnpacker) unpackLongHeader(hd headerDecryptor, hdr *wire.Header, data []byte) (*wire.ExtendedHeader, error) {
	extHdr, err := unpackLongHeader(hd, hdr, data)
	if err != nil && err != wire.ErrInvalidReservedBits {
		return nil, &headerParseError{err: err}
	}
	return extHdr, err
}

func unpackLongHeader(hd headerDecryptor, hdr *wire.Header, data []byte) (*wire.ExtendedHeader, error) {
	hdrLen := hdr.ParsedLen()
	if protocol.ByteCount(len(data)) < hdrLen+4+16 {
		return nil, fmt.Errorf("packet too small, expected at least 20 bytes after the header, got %d", protocol.ByteCount(len(data))-hdrLen)
	}
	// The packet number can be up to 4 bytes long, but we won't know the length until we decrypt it.
	// 1. save a copy of the 4 bytes
	origPNBytes := make([]byte, 4)
	copy(origPNBytes, data[hdrLen:hdrLen+4])
	// 2. decrypt the header, assuming a 4 byte packet number
	hd.DecryptHeader(
		data[hdrLen+4:hdrLen+4+16],
		&data[0],
		data[hdrLen:hdrLen+4],
	)
	// 3. parse the header (and learn the actual length of the packet number)
	extHdr, parseErr := hdr.ParseExtended(data)
	if parseErr != nil && parseErr != wire.ErrInvalidReservedBits {
		return nil, parseErr
	}
	// 4. if the packet number is shorter than 4 bytes, replace the remaining bytes with the copy we saved earlier
	if extHdr.PacketNumberLen != protocol.PacketNumberLen4 {
		copy(data[extHdr.ParsedLen():hdrLen+4], origPNBytes[int(extHdr.PacketNumberLen):])
	}
	return extHdr, parseErr
}
