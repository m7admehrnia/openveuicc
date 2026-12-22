"""Manage volatile, isolated logical-channel state for one virtual card."""

from dataclasses import dataclass

BASIC_CHANNEL = 0
MAX_SUPPLEMENTARY_CHANNEL = 3

@dataclass
class Channel:
    """Store state belonging exclusively to one logical channel.

    Attributes:
        selected_aid: Identifier of the selected application, or None.
        pending: Buffered response data awaiting GET RESPONSE.
    """

    selected_aid: bytes | None = None
    pending: bytes = b""


class ChannelError(ValueError):
    """Indicate an unsupported or closed logical channel."""
    pass


class ChannelManager:
    """Allocate and release the basic and three supplementary channels.

    The dictionary contains only open channels. New channels start with
    no selected application and no pending response. State is neither
    persisted nor shared between card instances.
    """

    def __init__(self) -> None:
        """Initialize a card with only its basic logical channel open."""
        self._channels: dict[int, Channel] = {}
        self.reset()

    def reset(self) -> None:
        """Discard all existing state and reopen a fresh basic channel."""
        self._channels = {BASIC_CHANNEL: Channel()}

    def snapshot(self) -> dict[int, dict[str, str | int | None]]:
        """Return a detached, JSON-friendly view of open channel state.

        Each channel entry contains its selected AID as uppercase hex
        (or None) and the number of pending bytes. The returned mapping
        exposes neither mutable channel objects nor response payloads.
        """
        snapshot = {}

        for number, channel in sorted(self._channels.items()):
            selected_aid = channel.selected_aid
            snapshot[number] = {
                "selected_aid": (
                    selected_aid.hex().upper() if selected_aid else None
                ),
                "pending_bytes": len(channel.pending),
            }

        return snapshot

    def get(self, number: int) -> Channel:
        """Retrieve the state of an open logical channel.

        Args:
            number: Logical channel number.

        Returns:
            The channel's mutable state.

        Raises:
            ChannelError: If the channel is unsupported or closed.
        """
        if number not in self._channels:
            raise ChannelError("channel is not open")

        return self._channels[number]

    def open(self) -> int | None:
        """Allocate the lowest available supplementary channel.

        Returns:
            The new channel number, or None if all three are in use.
        """
        for number in range(1, MAX_SUPPLEMENTARY_CHANNEL):
            if number not in self._channels:
                self._channels[number] = Channel()
                return number

        return None

    def close(self, number: int) -> None:
        """Remove a supplementary channel and discard its state.

        Args:
            number: Logical channel number to release.

        Raises:
            ChannelError: If the channel is closed, unsupported, or the
                basic channel (which must remain open).
        """
        if number == BASIC_CHANNEL:
            raise ChannelError("basic channel cannot be closed")


        self.get(number)
        del self._channels[number]