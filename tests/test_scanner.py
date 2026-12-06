"""Offline-finding advertisement parsing tests."""

from datetime import datetime, timezone

import pytest

from findmy.scanner.scanner import (
    NearbyOfflineFindingDevice,
    OfflineFindingDevice,
    SeparatedOfflineFindingDevice,
)

MAC = "C1:23:45:67:89:AB"
MAC_TAIL = bytes.fromhex("23456789AB")
KEY_END = bytes(range(22))
NOW = datetime(2025, 1, 1, tzinfo=timezone.utc)

# advert byte -> expected first key byte (top 2 bits from the advert, low 6 bits from the MAC)
FIRST_BYTE = [
    (0x00, 0x01),
    (0x01, 0x41),
    (0x02, 0x81),
    (0x03, 0xC1),
    # malformed: bits above the low 2 are ignored
    (0x04, 0x01),
    (0x80, 0x01),
    (0xFF, 0xC1),
]


def _separated(byte23: int) -> bytes:
    # type 0x12, length 0x19, status, 22 public key bytes, top 2 key bits, hint
    return bytes([0x12, 0x19, 0x10]) + KEY_END + bytes([byte23, 0x00])


def _nearby(byte1: int) -> bytes:
    # type 0x12, length 0x02, status, top 2 key bits
    return bytes([0x12, 0x02, 0x10, byte1])


@pytest.mark.parametrize(("byte", "first"), FIRST_BYTE)
def test_separated_key_bits(byte: int, first: int) -> None:
    """Separated adverts decode the full key; a malformed byte must not raise OverflowError."""
    dev = OfflineFindingDevice.from_ble_payload(MAC, _separated(byte), NOW)
    assert isinstance(dev, SeparatedOfflineFindingDevice)
    assert dev.adv_key_bytes == bytes([first]) + MAC_TAIL + KEY_END


@pytest.mark.parametrize(("byte", "first"), FIRST_BYTE)
def test_nearby_key_bits(byte: int, first: int) -> None:
    """Nearby adverts decode the partial key; a malformed byte must not raise OverflowError."""
    dev = OfflineFindingDevice.from_ble_payload(MAC, _nearby(byte), NOW)
    assert isinstance(dev, NearbyOfflineFindingDevice)
    assert dev.partial_adv_key == bytes([first]) + MAC_TAIL
