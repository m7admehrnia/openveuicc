import argparse
import sys
import json

from . import __version__
from .apdu import ResponseAPDU, CommandAPDU
from .card import VirtualCard, ISDR_AID

def exchange(card: VirtualCard, command: str) -> None:
    """Transmit one hexadecimal APDU and print its command/response trace.

    Args:
        card: Active virtual card. Reuse it across related commands.
        command: Hexadecimal command APDU, optionally containing spaces.

    Raises:
        ValueError: If the supplied string is not valid hexadecimal.
    """
    raw_command = bytes.fromhex(command)

    raw_response = card.transmit(raw_command)
    response = ResponseAPDU.parse(raw_response)

    print(f"> {raw_command.hex(' ').upper()}")
    print(f"< {response.to_bytes().hex(' ').upper()}")

    status_line = f"  SW={response.sw:04X}"
    if response.data:
        status_line += f"  DATA={response.data.hex().upper()}"

    print(status_line)


def shell(card: VirtualCard) -> None:
    """Read APDUs interactively while preserving one card session.

    Args:
        card: Virtual card used throughout the interactive session.

    The commands state, reset and quit control the local session rather
    than transmitting APDUs. Invalid input does not terminate the shell.
    """
    print("OpenVEUICC lab shell: enter hex APDUs; state, reset, quit")

    while True:
        try:
            line = input("apdu> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        action = line.lower()
        if action in ("quit", "exit"):
            break

        if action == "reset":
            card.reset()
            print("Card reset")
        elif action == "state":
            print(json.dumps(card.state(), indent=2))
        elif line:
            try:
                exchange(card, line)
            except ValueError as exc:
                print(f"Invalid hexadecimal input: {exc}", file=sys.stderr)


def _build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser for all supported CLI modes."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)

    subparsers = parser.add_subparsers(dest="action", required=True)

    replay = subparsers.add_parser(
        "send", help="send one or more APDUs to one card"
    )
    replay.add_argument("commands", nargs="+", help="quoted hex APDUs")

    subparsers.add_parser("shell", help="interactive stateful card session")
    subparsers.add_parser("demo", help="open, select, retrieve FCI, close")

    decode = subparsers.add_parser(
        "decode", help="decode a command without executing it"
    )
    decode.add_argument("command")

    return parser


def _run_demo(card: VirtualCard) -> None:
    """Execute the four-command Phase 1 ISD-R selection demonstration.

    Args:
        card: Virtual card used for the whole demonstration.
    """
    commands = [
        "0070000001",                    # Open supplementary channel 1.
        "01A4040010" + ISDR_AID.hex(),   # Select ISD-R without Le.
        "01C0000000",                    # Retrieve the buffered FCI.
        "00708001"                       # Close channel 1.
    ]

    for command in commands:
        exchange(card, command)


def _decode_command(command: str) -> None:
    """Print the decoded APDU fields as JSON without executing the APDU.

    Args:
        command: Hexadecimal representation of a complete command.

    Raises:
        ValueError: If the hex input or APDU structure is invalid.
    """
    decoded = CommandAPDU.parse(bytes.fromhex(command))
    fields = {
        "cla": f"{decoded.cla:02X}",
        "ins": f"{decoded.ins:02X}",
        "p1": f"{decoded.p1:02X}",
        "p2": f"{decoded.p2:02X}",
        "case": decoded.case.value,
        "lc": decoded.lc,
        "data": decoded.data.hex().upper(),
        "le": decoded.le,
    }

    print(json.dumps(fields, indent=2))


def main(argv: list[str] | None = None) -> int:
    """Run the requested command-line operation.

    Args:
        argv: Arguments excluding the program name. None uses sys.argv.

    Returns:
        Zero when the CLI completes normally.

    Raises:
        SystemExit: If command-line parsing fails or input is malformed.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)

    card = VirtualCard()

    try:
        if args.action == "send":
            for command in args.commands:
                exchange(card, command)
        elif args.action == "shell":
            shell(card)
        elif args.action == "demo":
            _run_demo(card)
        elif args.action == "decode":
            _decode_command(args.commad)
    except ValueError as exc:
        parser.exit(2, f"Invalid APDU input: {exc}\n")

    return 0
