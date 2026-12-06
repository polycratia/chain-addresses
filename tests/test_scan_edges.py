"""Edge cases and failure modes of rescanning a branch and of the ledger's guards.

The suite beside this one checks that a scan finds what was paid and stops
where a watching wallet stops. These are the awkward ones: the top of the
branch, a blank line among the addresses seen, an encoder whose case carries
meaning, a widened rescan that recovers a cursor stuck at the frontier, and the
two guards on the key held online -- including which of them answers first when
a key fails both.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, dataclass, replace

import pytest

from chain_addresses import (
    ENCODERS,
    HARDENED_OFFSET,
    AddressLedger,
    ExtendedPublicKey,
    GapLimitError,
    LedgerError,
    Network,
    ScanResult,
    chain_info,
)
from chain_addresses.bip32 import PUBLIC_VERSIONS
from chain_addresses.secp256k1 import compress, point_from_scalar

KEY = compress(point_from_scalar(1))

# Shaped like m/84'/0'/0': depth 3, reached by a hardened index.
ACCOUNT = ExtendedPublicKey(
    version=0x0488B21E,
    depth=3,
    parent_fingerprint=b"\x0f\x1e\x2d\x3c",
    child_number=HARDENED_OFFSET,
    chain_code=bytes(range(32)),
    public_key=KEY,
)

MASTER = ExtendedPublicKey(
    version=0x0488B21E,
    depth=0,
    parent_fingerprint=b"\x00\x00\x00\x00",
    child_number=0,
    chain_code=bytes(range(32)),
    public_key=KEY,
)

UNHARDENED_ACCOUNT = replace(ACCOUNT, child_number=7)

TPUB_VERSION = 0x043587CF

# Which network each serialisation prefix belongs to, written out rather than
# read from the ledger, so a change to that table fails here.
PREFIX_NETWORKS = {
    "xpub": Network.MAINNET,
    "ypub": Network.MAINNET,
    "zpub": Network.MAINNET,
    "tpub": Network.TESTNET,
    "upub": Network.TESTNET,
    "vpub": Network.TESTNET,
}

VERSIONS = {prefix: version for version, prefix in PUBLIC_VERSIONS.items()}


def ledger(name: str = "bitcoin-p2wpkh", **kwargs) -> AddressLedger:
    return AddressLedger(ACCOUNT, name, **kwargs)


@dataclass(frozen=True)
class HexEncoder:
    """An encoder of no registered chain, so nothing is known about its case."""

    name: str = "hex"

    def encode(self, public_key: bytes) -> str:
        return public_key.hex()


# Where a scan stops: the gap limit, and the end of the branch.


def test_a_scan_stops_at_the_end_of_the_branch() -> None:
    book = ledger(gap_limit=5)
    result = book.scan([], start=HARDENED_OFFSET - 3)
    assert result.used == ()
    assert result.stopped_at == HARDENED_OFFSET
    assert result.scanned == 3


def test_the_last_index_of_the_branch_can_still_be_found() -> None:
    book = ledger(gap_limit=3)
    last = HARDENED_OFFSET - 1
    result = book.scan([book.address_at(last).address], start=last - 1)
    assert result.used == (last,)
    assert result.last_used == last
    assert result.stopped_at == HARDENED_OFFSET


def test_a_deposit_at_the_start_index_counts_as_a_hit() -> None:
    book = ledger(gap_limit=2)
    result = book.scan([book.address_at(4).address], start=4)
    assert result.used == (4,)
    assert result.stopped_at == 7
    assert result.scanned == 3


def test_a_widened_rescan_leaves_the_ledger_policy_alone() -> None:
    book = ledger(gap_limit=5)
    result = book.scan([], gap_limit=25)
    assert result.gap_limit == 25
    assert result.stopped_at == 25
    assert book.gap_limit == 5


def test_a_rescan_recovers_a_cursor_stuck_at_the_frontier() -> None:
    book = ledger(gap_limit=2)
    book.issue()
    book.issue()
    with pytest.raises(GapLimitError):
        book.issue()
    result = book.scan([book.address_at(5).address], gap_limit=10)
    assert result.used == (5,)
    assert book.next_index == 2
    book.mark_used(result.used[-1])
    assert book.issue().index == 6


# What is handed in to be matched.


def test_scan_takes_any_iterable_of_addresses() -> None:
    book = ledger(gap_limit=3)
    seen = (address for address in [book.address_at(1).address])
    assert book.scan(seen).used == (1,)


def test_a_blank_entry_matches_nothing_and_comes_back_stripped() -> None:
    result = ledger(gap_limit=2).scan(["   "])
    assert result.used == ()
    assert result.unmatched == ("",)


def test_unmatched_carries_the_address_as_it_was_first_handed_in() -> None:
    book = ledger()
    far = book.address_at(100).address
    result = book.scan([f"  {far.upper()}  ", far])
    assert result.used == ()
    assert result.unmatched == (far.upper(),)


def test_two_cases_of_one_address_fold_to_a_single_index() -> None:
    book = ledger(gap_limit=4)
    address = book.address_at(2).address
    result = book.scan([address, address.upper()])
    assert result.used == (2,)
    assert result.unmatched == ()


def test_an_address_of_another_format_comes_back_unmatched() -> None:
    book = ledger(gap_limit=3)
    other = ledger("bitcoin-p2pkh", gap_limit=3).address_at(1).address
    result = book.scan([other])
    assert result.used == ()
    assert result.unmatched == (other,)


def test_a_taproot_address_in_upper_case_still_matches() -> None:
    book = ledger("bitcoin-p2tr", gap_limit=3)
    assert book.scan([book.address_at(1).address.upper()]).used == (1,)


def test_hex_matches_whatever_case_the_prefix_and_body_were_copied_in() -> None:
    book = ledger("evm", gap_limit=5)
    address = book.address_at(3).address
    assert book.scan([address.lower()]).used == (3,)
    assert book.scan(["0X" + address[2:]]).used == (3,)


def test_an_encoder_outside_the_registry_is_compared_exactly() -> None:
    book = AddressLedger(ACCOUNT, HexEncoder(), gap_limit=3)
    address = book.address_at(1).address
    assert book.scan([address]).used == (1,)
    loud = book.scan([address.upper()])
    assert loud.used == ()
    assert loud.unmatched == (address.upper(),)


def test_a_branch_key_scans_the_same_indexes_as_the_branch_below_an_account() -> None:
    external = ledger(gap_limit=3)
    book = AddressLedger(ACCOUNT.child(0), "bitcoin-p2wpkh", branch=None, gap_limit=3)
    address = external.address_at(1).address
    assert book.address_at(1).address == address
    assert book.address_at(1).path == "1"
    assert book.scan([address]).used == (1,)


# What a scan hands back.


def test_a_result_counts_what_was_derived_not_what_was_found() -> None:
    result = ScanResult(used=(2,), start=1, stopped_at=9, gap_limit=5)
    assert result.scanned == 8
    assert result.last_used == 2
    assert result.unmatched == ()


def test_a_result_cannot_be_edited_by_a_caller() -> None:
    result = ledger(gap_limit=2).scan([])
    with pytest.raises(FrozenInstanceError):
        result.used = (1,)


# The two guards on the key held online.


@pytest.mark.parametrize("prefix", sorted(PREFIX_NETWORKS))
@pytest.mark.parametrize("name", sorted(ENCODERS))
def test_a_key_drives_only_the_encoders_of_its_own_network(
    name: str, prefix: str
) -> None:
    account = replace(ACCOUNT, version=VERSIONS[prefix])
    encoder_network = chain_info(name).network
    if encoder_network in (Network.ANY, PREFIX_NETWORKS[prefix]):
        assert AddressLedger(account, name).encoder.name == name
    else:
        with pytest.raises(LedgerError, match="never scans"):
            AddressLedger(account, name)


@pytest.mark.parametrize("branch", [0, 1, None])
def test_a_master_key_is_refused_however_it_is_passed(branch: int | None) -> None:
    with pytest.raises(LedgerError, match="master key"):
        AddressLedger(MASTER, "bitcoin-p2wpkh", branch=branch)


def test_an_account_reached_by_a_non_hardened_index_is_refused() -> None:
    with pytest.raises(LedgerError, match="non-hardened index 7"):
        AddressLedger(UNHARDENED_ACCOUNT, "bitcoin-p2wpkh")


def test_the_same_key_passed_as_a_branch_is_accepted() -> None:
    # A branch is reached by a non-hardened index by construction, so the index
    # recorded in the key says nothing about the step above the account.
    book = AddressLedger(UNHARDENED_ACCOUNT, "bitcoin-p2wpkh", branch=None)
    assert book.branch is None
    assert book.issue().path == "0"


def test_a_network_mismatch_is_reported_before_a_missing_hardened_step() -> None:
    testnet_master = replace(MASTER, version=TPUB_VERSION)
    with pytest.raises(LedgerError, match="never scans"):
        AddressLedger(testnet_master, "bitcoin-p2wpkh")


def test_a_refused_key_is_refused_on_restore_too() -> None:
    state = ledger().state()
    state["account"] = MASTER.serialize()
    with pytest.raises(LedgerError, match="master key"):
        AddressLedger.restore(state)
