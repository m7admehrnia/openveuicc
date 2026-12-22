"""Dispatch APDUs to the Phase 1 virtual eUICC.

The card core receives complete command bytes and returns complete response
bytes. It does not depend on a physical reader, LPA or network transport.
Only a minimal ISD-R selection and logical channel model is implemented;
ES10, authentication and profile management are intentionally unsupported.
"""

from .apdu import SW, APDUFormatError, CommandAPDU, ResponseAPDU
from .apdu.response import remaining, correct_length
from .apdu.channel import Channel, ChannelManager, ChannelError

# Public ISD-R application identifier, not a subscriber identifier or secret.
ISDR_AID = bytes.fromhex("A0000005591010FFFFFFFF8900000100")

# Minimal BER-TLV FCI: 6F encloses 84 (DF name). Each tag/length is one
# byte here. This deliberately omits the mandatory SGP.22 RSP capability
# template and advertises no supported specification version.
ISDR_FCI = (
    bytes([0x6F, len(ISDR_AID) + 2, 0x84, len(ISDR_AID)]) + ISDR_AID
)

# Instruction and class values for the supported command subset.
_INS_SELECT = 0xA4
_INS_MANAGE_CHANNEL = 0x70
_INS_GET_RESPONSE = 0xC0

_CLA_INTERINDUSTRY = 0x00
_CLA_PROPRIETARY = 0x80
_CHANNEL_MASK = 0x03
_CLASS_MASK = 0xFC

# SELECT parameters for exact application selection by DF name.
_SELECT_BY_AID = 0x04
_SELECT_RETURN_FCI = 0x00
_SELECT_NO_RESPONSE = 0x0C
_MIN_AID_LENGTH = 5
_MAX_AID_LENGTH = 16

# MANAGE CHANNEL parameters: card-assigned open and explicit close.
_OPEN_CHANNEL = 0x00
_CLOSE_CHANNEL = 0x80
_AUTO_ASSIGN_CHANNEL = 0x00
_MAX_ENCODED_CHANNEL = 19


class VirtualCard:
    """Model one stateful virtual eUICC for sequential laboratory use.

    Every instance owns an independent logical-channel manager. The card
    is intentionally single-client, in-memory and not thread-safe.

    Attributes:
        channels: Manager of open logical channels and their state.
    """

    def __init__(self) -> None:
        """Create a fresh card with an open, unselected basic channel."""
        self.channels = ChannelManager()

    def reset(self) -> None:
        """Clear volatile card state, including extra logical channels."""
        self.channels.reset()

    def state(self) -> None:
        """Return a detached snapshot of the current channel state."""
        return self.channels.snapshot()

    def transmit(self, raw: bytes) -> bytes:
        """Process one complete command at the transport boundary.

        Args:
            raw: Wire-encoded command APDU.

        Returns:
            Wire-encoded response APDU. Malformed command framing is
            translated into status 6700 rather than a parser exception.
        """
        try:
            command = CommandAPDU.parse(raw)
        except APDUFormatError:
            return ResponseAPDU(sw=SW.WRONG_LENGTH).to_bytes()

        return self.dispatch(command).to_bytes()

    @staticmethod
    def _validate_class(cla: int) -> SW | None:
        """Check whether a CLA byte belongs to the supported lab subset.

        Args:
            cla: Command class byte.

        Returns:
            None for plain first-coding CLA (00-03 or 80-83), otherwise
            the appropriate unsupported-channel/class/feature status.

        Note:
            The order and classifications here preserve the Phase 1
            error contract, not every possible ISO/ETSI CLA combination.
        """
        if cla in range(0x40, 0x80) or cla in range(0xC0, 0x100):
            if cla == 0xFF:
                return SW.CLA_NOT_SUPPORTED

            # Second CLA coding addresses extended logical channels.
            return SW.CHANNEL_NOT_SUPPORTED

        base_class = cla & _CLASS_MASK
        
        if base_class in (_CLA_INTERINDUSTRY, _CLA_PROPRIETARY):
            return None

        if base_class in (0x0C, 0x04, 0x08, 0x8C, 0x84, 0x88):
            return SW.SECURE_MESSAGING_NOT_SUPPORTED

        if base_class in (0x10, 0x90):
            return SW.CHAINING_NOT_SUPPORTED

        return SW.CLA_NOT_SUPPORTED

    def dispatch(self, cmd: CommandAPDU) -> ResponseAPDU:
        """Validate a decoded command and route it to its handler.

        Args:
            cmd: Structurally decoded command APDU.

        Returns:
            The handler response, or an explicit unsupported/error status.

        Validation order is class, open-channel availability, then
        instruction-specific semantics. Unsupported instructions do
        not pretend to execute successfully.
        """
        class_error = self._validate_class(cmd.cla)
        if class_error is not None:
            return ResponseAPDU(sw=class_error)

        base_class = cmd.cla & _CLASS_MASK
        channel_number = cmd.cla & _CHANNEL_MASK

        try:
            channel = self.channels.get(channel_number)
        except ChannelError:
            return ResponseAPDU(sw=SW.CHANNEL_NOT_SUPPORTED)

        # A new command invalidates pending response data on its own
        # channel only. GET RESPONSE must retain the buffer to read it.
        if cmd.ins != _INS_GET_RESPONSE:
            channel.pending = b""

        # Proprietary CLA is recognized, but no proprietary instruction
        # (including STORE DATA for ES10) is implemented in Phase 1.
        if base_class == _CLA_PROPRIETARY:
            return ResponseAPDU(sw=SW.INS_NOT_SUPPORTED)

        if cmd.ins == _INS_SELECT:
            return self._select(cmd, channel)

        if cmd.ins == _INS_MANAGE_CHANNEL:
            return self._manage_channel(cmd)

        if cmd.ins == _INS_GET_RESPONSE:
            return self._get_response(cmd, channel)

        return ResponseAPDU(sw=SW.INS_NOT_SUPPORTED)

    def _select(self, cmd: CommandAPDU, channel: Channel) -> ResponseAPDU:
        """Select ISD-R by its complete application identifier.

        Args:
            cmd: SELECT command (P1=04; P2=00 or 0C).
            channel: Channel on which the selection takes effect.

        Returns:
            Minimal FCI directly, a 61xx status indicating buffered FCI,
            success without data, or a validation error.
        """
        if cmd.p1 != _SELECT_BY_AID or cmd.p2 not in (
            _SELECT_RETURN_FCI,
            _SELECT_NO_RESPONSE,
        ):
            return ResponseAPDU(sw=SW.INCORRECT_P1_P2)

        if not _MIN_AID_LENGTH <= cmd.lc <= _MAX_AID_LENGTH:
            return ResponseAPDU(sw=SW.WRONG_LENGTH)

        if cmd.data != ISDR_AID:
            return ResponseAPDU(sw=SW.FILE_NOT_FOUND)

        if cmd.p2 == _SELECT_NO_RESPONSE:
            if cmd.le is not None:
                return ResponseAPDU(sw=SW.WRONG_LENGTH)

            channel.selected_aid = ISDR_AID
            return ResponseAPDU()

        # Check expected response length before modifying selection.
        if cmd.le is not None and cmd.le < len(ISDR_FCI):
            return ResponseAPDU(sw=correct_length(len(ISDR_FCI)))

        channel.selected_aid = ISDR_AID

        # The lab models case 3 SELECT by buffering its FCI. A case 4
        # command with sufficient Le can return the FCI immediately.
        if cmd.le is None:
            channel.pending = ISDR_FCI
            return ResponseAPDU(sw=remaining(len(ISDR_FCI)))

        return ResponseAPDU(ISDR_FCI)

    def _manage_channel(self, cmd: CommandAPDU) -> ResponseAPDU:
        """Open or explicitly close a supplementary logical channel.

        Args:
            cmd: MANAGE CHANNEL command with no payload.

        Returns:
            Newly assigned channel number on open, status-only success
            on close, or an error for unavailable/invalid channels.
        """
        if cmd.data:
            return ResponseAPDU(sw=SW.WRONG_LENGTH)

        if cmd.p1 == _OPEN_CHANNEL and cmd.p2 == _AUTO_ASSIGN_CHANNEL:
            return self._open_channel(cmd)

        if cmd.p1 == _CLOSE_CHANNEL and 1 <= cmd.p2 <= _MAX_ENCODED_CHANNEL:
            return self._close_channel(cmd)

        return ResponseAPDU(sw=SW.INCORRECT_P1_P2)

    def _open_channel(self, cmd: CommandAPDU) -> ResponseAPDU:
        """Allocate a channel after validating the one-byte response Le.

        Args:
            cmd: Validated MANAGE CHANNEL open operation.

        Returns:
            Channel number plus success, 6C01 for incorrect Le, or
            6A81 when all supplementary channels are already open.
        """
        if cmd.le != 1:
            return ResponseAPDU(sw=correct_length(1))

        channel_number = self.channels.open()
        if channel_number is None:
            return ResponseAPDU(sw=SW.FUNCTION_NOT_SUPPORTED)

        return ResponseAPDU(bytes([channel_number]))

    def _close_channel(self, cmd: CommandAPDU) -> ResponseAPDU:
        """Close the channel identified by P2 in a valid close operation.

        Args:
            cmd: Validated MANAGE CHANNEL close operation.

        Returns:
            Status-only success, a length error, or 6881 if the target
            channel is not currently available.
        """
        if cmd.le is not None:
            return ResponseAPDU(sw=SW.WRONG_LENGTH)

        try:
            self.channels.close(cmd.p2)
        except ChannelError:
            return ResponseAPDU(sw=SW.CHANNEL_NOT_SUPPORTED)

        return ResponseAPDU()

    @staticmethod
    def _get_response(cmd: CommandAPDU, channel: Channel) -> ResponseAPDU:
        """Consume up to Le bytes from the channel's pending buffer.

        Args:
            cmd: GET RESPONSE command, with zero P1/P2 and an Le.
            channel: Channel whose buffered data is being requested.

        Returns:
            Requested response bytes, followed by 61xx if further bytes
            remain or 9000 if the buffer is fully consumed. Returns
            an error if parameters are invalid or no data is pending.
        """
        if cmd.p1 or cmd.p2:
            return ResponseAPDU(sw=SW.INCORRECT_P1_P2)

        if cmd.data or cmd.le is None:
            return ResponseAPDU(sw=SW.WRONG_LENGTH)

        if not channel.pending:
            return ResponseAPDU(sw=SW.CONDITIONS_NOT_SATISFIED)

        # Slicing naturally returns all remaining data when Le is larger
        # than the buffer. Only the bytes actually returned are consumed.
        data = channel.pending[:cmd.le]
        channel.pending = channel.pending[cmd.le:]
        status = remaining(len(channel.pending)) if channel.pending else SW.OK

        return ResponseAPDU(data, status)


