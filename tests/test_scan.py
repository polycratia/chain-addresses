"""A scan must find the paid indexes and stop where a watching wallet stops."""

from __future__ import annotations

import pytest

from chain_addresses import (
    HARDENED_OFFSET,
    AddressLedger,
    ExtendedPublicKey,
    LedgerError,
)
from chain_addresses.secp256k1 import compress, point_from_scalar

# Shaped like m/84'/0'/0': depth 3, reached by a hardened index.
ACCOUNT = ExtendedPublicKey(
    version=0x0488B21E,
    depth=3,
    parent_fingerprint=b"\x0f\x1e\x2d\x3c",
    child_number=HARDENED_OFFSET,
    chain_code=bytes(range(32)),
    public_key=compress(point_from_scalar(1)),
)


def ledger(name: str = "bitcoin-p2wpkh", **kwargs) -> AddressLedger:
    return AddressLedger(ACCOUNT, name, **kwargs)


def addresses(book: AddressLedger, *indexes: int) -> list[str]:
    return [book.address_at(index).address for index in indexes]


def test_a_scan_finds_the_indexes_whose_addresses_were_seen() -> None:
    book = ledger()
    result = book.scan(addresses(book, 0, 3, 7))
    assert result.used == (0, 3, 7)
    assert result.last_used == 7
    assert result.unmatched == ()


def test_a_scan_leaves_the_cursor_where_it_was() -> None:
    book = ledger()
    book.issue()
    result = book.scan(addresses(book, 5))
    assert result.used == (5,)
    assert book.next_index == 1
    assert book.last_used is None


def test_marking_the_highest_scanned_index_resumes_the_ledger() -> None:
    book = ledger()
    result = book.scan(addresses(book, 4))
    book.mark_used(result.used[-1])
    assert book.last_used == 4
    assert book.next_index == 5
    assert book.issue().index == 5


def test_a_scan_that_finds_nothing_stops_a_gap_limit_in() -> None:
    book = ledger(gap_limit=5)
    result = book.scan([])
    assert result.used == ()
    assert result.last_used is None
    assert result.start == 0
    assert result.stopped_at == 5
    assert result.scanned == 5
    assert result.gap_limit == 5


def test_a_hit_moves_the_window_forward() -> None:
    book = ledger(gap_limit=5)
    result = book.scan(addresses(book, 4, 8))
    assert result.used == (4, 8)
    assert result.stopped_at == 14


def test_an_address_past_the_frontier_is_not_found() -> None:
    book = ledger(gap_limit=5)
    far = addresses(book, 30)
    result = book.scan(far)
    assert result.used == ()
    assert result.unmatched == tuple(far)
    assert result.stopped_at == 5


def test_a_raised_limit_reaches_an_address_the_default_misses() -> None:
    book = ledger(gap_limit=5)
    far = addresses(book, 30)
    result = book.scan(far, gap_limit=40)
    assert result.used == (30,)
    assert result.unmatched == ()


def test_scanning_from_a_later_index_skips_what_lies_behind_it() -> None:
    book = ledger()
    seen = addresses(book, 0, 11)
    result = book.scan(seen, start=10)
    assert result.used == (11,)
    assert result.start == 10
    assert result.unmatched == (seen[0],)


def test_an_address_of_another_branch_comes_back_unmatched() -> None:
    book = ledger()
    other = AddressLedger(ACCOUNT, "bitcoin-p2wpkh", branch=1)
    seen = addresses(book, 1) + addresses(other, 1)
    result = book.scan(seen)
    assert result.used == (1,)
    assert result.unmatched == (other.address_at(1).address,)


def test_an_issued_address_that_was_never_paid_leaves_no_trace() -> None:
    book = ledger()
    issued = [book.issue().index for _ in range(3)]
    assert issued == [0, 1, 2]
    assert book.scan([]).used == ()


def test_bech32_case_does_not_hide_a_deposit() -> None:
    book = ledger()
    seen = [address.upper() for address in addresses(book, 2)]
    assert book.scan(seen).used == (2,)


def test_hex_case_does_not_hide_a_deposit() -> None:
    book = ledger("evm")
    seen = [address.lower() for address in addresses(book, 2)]
    assert book.scan(seen).used == (2,)


def test_a_base58_address_is_matched_exactly() -> None:
    # Case carries meaning in Base58Check, so a lowered copy is another string.
    book = ledger("bitcoin-p2pkh")
    seen = [address.lower() for address in addresses(book, 2)]
    result = book.scan(seen)
    assert result.used == ()
    assert result.unmatched == tuple(seen)


def test_surrounding_whitespace_is_ignored() -> None:
    book = ledger()
    assert book.scan([f"  {addresses(book, 1)[0]}\n"]).used == (1,)


def test_the_same_address_handed_in_twice_is_one_index() -> None:
    book = ledger()
    result = book.scan(addresses(book, 1) * 3)
    assert result.used == (1,)
    assert result.unmatched == ()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"gap_limit": 0},
        {"gap_limit": -1},
        {"start": -1},
        {"start": HARDENED_OFFSET},
    ],
)
def test_a_scan_validates_its_arguments(kwargs: dict) -> None:
    with pytest.raises(LedgerError):
        ledger().scan([], **kwargs)
