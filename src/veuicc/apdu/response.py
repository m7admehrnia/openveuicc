"""Construct and decode response APDUs and their status words.

A response APDU contains an optional data field followed by exactly two
status bytes. Status values describe the result of command execution;
the card dispatcher determines when each value should be returned.
"""

from dataclasses import dataclass
from enum import IntEnum


class SW(IntEnum):
    """Fixed status words used by the Phase 1 emulator."""

    OK = 0x9000
    WRONG_LENGTH = 0x6700
    CHANNEL_NOT_SUPPORTED = 0x6881
    SECURE_MESSAGING_NOT_SUPPORTED = 0x6882
    CHAINING_NOT_SUPPORTED = 0x6884
    CONDITIONS_NOT_SATISFIED = 0x6985
    FILE_NOT_FOUND = 0x6A82
    FUNCTION_NOT_SUPPORTED = 0x6A81
    INCORRECT_P1_P2 = 0x6A86
    INS_NOT_SUPPORTED = 0x6D00
    CLA_NOT_SUPPORTED = 0x6E00


def remaining(length: int) -> int:
    """Encode a 61xx status word for buffered response data.

    Args:
        length: Positive number of bytes still available.

    Returns:
        61xx, with SW2 indicating 1–255 bytes, or 00 for 256 or more.

    Raises:
        ValueError: If length is not positive.
    """
    if length <= 0:
        raise ValueError("remaining length must be positive")

    # A single status byte cannot represent 256 or greater directly.
    return 0x6100 | (length if length < 256 else 0)


def correct_length(length: int) -> int:
    """Encode a 6Cxx status word indicating the expected short Le.

    Args:
        length: Correct decoded expected length, between 1 and 256.

    Returns:
        6Cxx; SW2=00 indicates a length of 256.

    Raises:
        ValueError: If the length cannot be represented as short Le.
    """
    if not 1 <= length <= 256:
        raise ValueError("Le must be in 1-256")

    return 0x6C00 | (length % 256)


@dataclass(frozen=True)
class ResponseAPDU:
    """Represent an immutable response ready for transmission.

    Attributes:
        data: Optional response payload, excluding status bytes.
        sw: Combined 16-bit SW1/SW2 status word. Defaults to success.
    """

    data = bytes = b""
    sw: int = SW.OK

    def __post_init__(self) -> None:
        """Validate that the status word fits exactly two bytes.

        Raises:
            ValueError: If the status word is outside 0x0000–0xFFFF.
        """
        if not 0 <= self.sw <= 0xFFFF:
            raise ValueError("status word must fit two bytes")

    @property
    def sw1(self) -> int:
        """Return the high-order status byte."""
        return self.sw1 >> 8

    @property
    def sw2(self) -> int:
        """Return the lower-order status byte."""
        return self.sw & 0xFF

    def to_byte(self) -> bytes:
        """Serialize the payload followed by SW1 and SW2 in wire order."""
        return self.data + int(self.sw).to_bytes(2, "big")

    @classmethod
    def parse(cls, raw: bytes) -> "ResponseAPDU":
        """Separate the response payload from its trailing status word.

        Args:
            raw: Complete response APDU bytes.

        Returns:
            Decoded response containing data and status.

        Raises:
            ValueError: If fewer than two status bytes are present.
        """
        if len(raw) < 2:
            raise ValueError("response must include SW1 and SW2")

        return cls(bytes(raw[:-2]), int.from_bytes(raw[-2:], "big"))