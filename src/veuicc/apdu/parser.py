"""Decode complete ISO 7816-4 command APDUs without executing them.

The parser handles short and extended length encodings independently of
instruction semantics. Card-specific validation belongs in the dispatcher.
"""

from dataclasses import dataclass
from enum import Enum

HEADER_LENGTH = 4
MAX_SHORT_LE = 256
MAX_EXTENDED_LE = 65_536
EXTENDED_LENGTH_FIELD_SIZE = 3  # Zero marker followed by two length bytes.


class APDUFormatError(ValueError):
    """Indicate an incomplete or structurally invalid command APDU."""


class Case(str, Enum):
    """Identify the seven supported command APDU encoding cases."""

    CASE1 = "1"    # Header only.
    CASE2S = "2S"  # Short Le, no command data.
    CASE3S = "3S"  # Short Lc and command data, no Le.
    CASE4S = "4S"  # Short Lc, command data and short Le.
    CASE2E = "2E"  # Extended Le, no command data.
    CASE3E = "3E"  # Extended Lc and command data, no Le.
    CASE4E = "4E"  # Extended Lc, command data and extended Le.


@dataclass(frozen=True)
class CommandAPDU:
    """Represent an immutable, decoded command APDU.

    Attributes:
        cla: Instruction class byte, including channel information.
        ins: Instruction byte identifying the requested operation.
        p1: First instruction-specific parameter.
        p2: Second instruction-specific parameter.
        data: Command payload, excluding length fields.
        le: Decoded expected response length (Ne), or None if absent.
            Encoded zero is normalized to 256 or 65536, depending on
            whether the command uses short or extended length encoding.
        case: Encoding case determined from the original message.
    """

    cla: int
    ins: int
    p1: int
    p2: int
    data: bytes = b""
    le: int | None = None
    case: Case = Case.CASE1

    @property
    def lc(self) -> int:
        """Return the number of command data bytes (decoded Nc)."""
        return len(self.data)

    @property
    def extended(self) -> bool:
        """Return whether the command uses extended length encoding."""
        return self.case in (Case.CASE2E, Case.CASE3E, Case.CASE4E)

    @classmethod
    def parse(cls, raw: bytes) -> "CommandAPDU":
        """Decode an entire command APDU from its wire representation.

        Args:
            raw: Complete command bytes, beginning with CLA, INS, P1, P2.

        Returns:
            A decoded command containing the header, payload and length.

        Raises:
            APDUFormatError: If the header is incomplete or the body
                length does not match a supported encoding case.
        """
        raw = bytes(raw)
        if len(raw) < HEADER_LENGTH:
            raise APDUFormatError("header requires four bytes")

        header = raw[:HEADER_LENGTH]
        body = raw[HEADER_LENGTH:]

        # The total body length must be inspected before treating the
        # first body byte as Lc: a lone byte is always short Le (case 2S).
        if not body:
            return cls(*header)
        if len(body) == 1:
            return cls(*header, le=body[0] or MAX_SHORT_LE, case=Case.CASE2S)

        if body[0] != 0:
            return cls._parse_short_body(header, body)

        # A zero marker followed by further bytes introduces extended
        # length encoding. It is not an Lc of zero.
        return cls._parse_extended_body(header, body)

    @classmethod
    def _parse_short_body(
        cls, header: bytes, body: bytes
    ) -> "CommandAPDU":
        """Decode case 3S or 4S after the caller identifies short Lc.

        Args:
            header: Four fixed command header bytes.
            body: Nonzero one-byte Lc followed by data and optional Le.

        Returns:
            The decoded short command.

        Raises:
            APDUFormatError: If Lc does not account for the entire body.
        """
        data_length = body[0]
        data_end = 1 + data_length

        if len(body) == data_end:
            return cls(*header, data=body[1:data_end], case=Case.CASE3S)

        if len(body) == data_end + 1:
            # Encoded short Le=00 requests 256 bytes, not zero.
            expected_length = body[data_end] or MAX_SHORT_LE
            return cls(
                *header,
                data=body[1:data_end],
                le=expected_length,
                case=Case.CASE4S,
            )

        raise APDUFormatError("short Lc does not match command length")

    @classmethod
    def _parse_extended_body(
        cls, header: bytes, body: bytes
    ) -> "CommandAPDU":
        """Decode case 2E, 3E or 4E after the zero length marker.

        Args:
            header: Four fixed command header bytes.
            body: Extended length marker and the remaining command data.

        Returns:
            The decoded extended command.

        Raises:
            APDUFormatError: For truncated lengths, zero extended Lc,
                or inconsistent body sizes.
        """
        if len(body) < EXTENDED_LENGTH_FIELD_SIZE:
            raise APDUFormatError("truncated extended length")

        length = int.from_bytes(body[1:3], "big")

        # In case 2E the two bytes following the marker encode Le. In
        # cases 3E/4E they encode Lc, which must be strictly positive.
        if len(body) == EXTENDED_LENGTH_FIELD_SIZE:
            return cls(*header, le=length or MAX_EXTENDED_LE, case=Case.CASE2E)

        if length == 0:
            raise APDUFormatError("extended Lc cannot be zero")

        data_end = EXTENDED_LENGTH_FIELD_SIZE + length
        if len(body) == data_end:
            return cls(*header, data=body[3:data_end], case=Case.CASE3E)

        if len(body) == data_end + 2:
            expected_length = int.from_bytes(body[data_end:], "big")
            return cls(
                *header,
                data=body[3:data_end],
                le=expected_length or MAX_EXTENDED_LE,
                case=Case.CASE4E,
            )

        raise APDUFormatError("extended Lc does not match command length")
