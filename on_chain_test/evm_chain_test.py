"""Live EVM chain test for LiberSwap's Sepolia and Polygon Amoy deployments.

LiberSwap transaction templates reduce to ordinary account-to-account
transfers on EVM-compatible chains.  This script exercises that chain layer:
RPC connectivity, account creation/listing, balance queries, and batched
native transfers with confirmation latency, throughput, and gas summaries.

The paper's B0 ledger is represented by Sepolia and B1 by Polygon Amoy.  A
swap can therefore be exercised on both networks by running this script once
with ``--chain sepolia`` and once with ``--chain polygon``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_DOWN
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
from eth_account import Account


SCRIPT_DIR = Path(__file__).resolve().parent
WAD = Decimal(10**18)
WAD_QUANT = Decimal("0.000000000000000001")
GWEI = Decimal(1_000_000_000)
DEFAULT_GAS_LIMIT = 21000


@dataclass(frozen=True)
class Network:
    """One EVM test network used by a LiberSwap chain role."""

    name: str
    chain: str
    chain_id: int
    symbol: str
    rpc_urls: Tuple[str, ...]
    env_rpc: str
    default_account_file: str
    faucets: Tuple[Tuple[str, str], ...]
    priority_fee_gwei: str


NETWORKS = {
    "sepolia": Network(
        name="Sepolia",
        chain="sepolia",
        chain_id=11155111,
        symbol="ETH",
        rpc_urls=(
            "https://ethereum-sepolia.publicnode.com",
            "https://rpc.sepolia.org",
            "https://sepolia.drpc.org",
            "https://rpc2.sepolia.org",
        ),
        env_rpc="SEPOLIA_RPC_URL",
        default_account_file="sepolia_accounts.json",
        faucets=(
            ("Paradigm", "https://faucet.paradigm.xyz/"),
            ("Sepolia.dev", "https://faucet.sepolia.dev/"),
            ("PK910", "https://sepolia-faucet.pk910.de/"),
        ),
        priority_fee_gwei="1",
    ),
    "polygon": Network(
        name="Polygon Amoy",
        chain="polygon",
        chain_id=80002,
        symbol="POL",
        rpc_urls=(
            "https://polygon-amoy-bor-rpc.publicnode.com",
            "https://rpc-amoy.polygon.technology",
            "https://polygon-amoy.drpc.org",
        ),
        env_rpc="POLYGON_AMOY_RPC_URL",
        default_account_file="polygon_amoy_accounts.json",
        faucets=(
            ("Polygon", "https://faucet.polygon.technology/"),
            ("Alchemy", "https://www.alchemy.com/faucets/polygon-amoy"),
            ("QuickNode", "https://faucet.quicknode.com/polygon/amoy"),
            ("GetBlock", "https://getblock.io/faucet/polygon-amoy/"),
        ),
        priority_fee_gwei="30",
    ),
}


def get_network(name: str) -> Network:
    try:
        return NETWORKS[name.lower()]
    except KeyError:
        choices = ", ".join(sorted(NETWORKS))
        raise ValueError(f"unknown chain {name!r}; expected one of: {choices}") from None


def hex_int(value: Any) -> int:
    if isinstance(value, int):
        return value
    return int(str(value), 16)


def with_0x(value: str) -> str:
    return value if value.startswith("0x") else "0x" + value


def token_amount(wei: int) -> Decimal:
    return Decimal(wei) / WAD


def format_amount(value: Decimal) -> str:
    text = format(value.quantize(WAD_QUANT, rounding=ROUND_DOWN), "f").rstrip("0").rstrip(".")
    return text or "0"


def parse_amount_to_wei(value: str) -> int:
    try:
        amount = Decimal(str(value))
    except InvalidOperation:
        raise ValueError(f"invalid token amount: {value}") from None
    if amount <= 0:
        raise ValueError("token amount must be positive")
    try:
        rounded = amount.quantize(WAD_QUANT, rounding=ROUND_DOWN)
        wei = int(rounded * WAD)
    except InvalidOperation:
        raise ValueError(f"token amount is too large: {value}") from None
    if wei <= 0:
        raise ValueError("token amount is below 1 wei")
    return wei


def parse_gwei(value: str) -> int:
    return int(Decimal(value) * GWEI)


class JsonRpcClient:
    """Small JSON-RPC client used by both test networks."""

    def __init__(self, rpc_url: str, timeout: int = 25):
        self.rpc_url = rpc_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.trust_env = False
        self._next_id = 1

    def call(self, method: str, params: Optional[List[Any]] = None) -> Any:
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id,
            "method": method,
            "params": params or [],
        }
        self._next_id += 1
        response = self.session.post(
            self.rpc_url,
            json=payload,
            timeout=self.timeout,
        )
        response.raise_for_status()
        data = response.json()
        if data.get("error"):
            raise RuntimeError(str(data["error"]))
        return data.get("result")

    def eth_chain_id(self) -> int:
        return hex_int(self.call("eth_chainId"))

    def eth_block_number(self) -> int:
        return hex_int(self.call("eth_blockNumber"))

    def eth_balance_wei(self, address: str) -> int:
        return hex_int(self.call("eth_getBalance", [address, "latest"]))

    def eth_transaction_count(self, address: str, block: str = "pending") -> int:
        return hex_int(self.call("eth_getTransactionCount", [address, block]))

    def eth_gas_price_wei(self) -> int:
        return hex_int(self.call("eth_gasPrice"))

    def latest_block(self) -> Dict[str, Any]:
        block = self.call("eth_getBlockByNumber", ["latest", False])
        return block if isinstance(block, dict) else {}

    def send_raw_transaction(self, raw_hex: str) -> str:
        return self.call("eth_sendRawTransaction", [raw_hex])

    def transaction_receipt(self, tx_hash: str) -> Optional[Dict[str, Any]]:
        receipt = self.call("eth_getTransactionReceipt", [tx_hash])
        return receipt if isinstance(receipt, dict) else None


def rpc_urls_for(network: Network, override: Optional[str]) -> List[str]:
    urls: List[str] = []
    selected = override or os.getenv(network.env_rpc, "")
    if selected:
        urls.append(selected.rstrip("/"))
    for url in network.rpc_urls:
        normalized = url.rstrip("/")
        if normalized not in urls:
            urls.append(normalized)
    return urls


def connect(network: Network, override: Optional[str] = None) -> JsonRpcClient:
    urls = rpc_urls_for(network, override)
    print(f"Connecting to {network.name} ({network.chain_id}) via {len(urls)} RPC endpoint(s)...")
    last_error: Optional[Exception] = None
    for index, url in enumerate(urls, start=1):
        client = JsonRpcClient(url)
        try:
            chain_id = client.eth_chain_id()
            block_number = client.eth_block_number()
            print(
                f"[{index}/{len(urls)}] {url} chain_id={chain_id} "
                f"expected={network.chain_id} block={block_number}"
            )
            if chain_id != network.chain_id:
                continue
            print(f"Connected to {network.name} at {url}")
            return client
        except Exception as exc:
            last_error = exc
            print(f"[{index}/{len(urls)}] {url} failed: {type(exc).__name__}: {exc}")
    suffix = f" Last error: {last_error}" if last_error is not None else ""
    raise RuntimeError(f"could not connect to any {network.name} RPC endpoint.{suffix}")


def load_accounts(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    with open(path, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        return []

    accounts: List[Dict[str, Any]] = []
    changed = False
    for item in raw:
        if not isinstance(item, dict):
            changed = True
            continue
        private_key = item.get("private_key")
        if not isinstance(private_key, str) or not private_key.strip():
            changed = True
            continue
        try:
            account = Account.from_key(with_0x(private_key))
        except Exception:
            changed = True
            continue
        derived = account.address
        stored = item.get("address")
        if isinstance(stored, str) and stored.strip():
            if stored.strip().lower() != derived.lower():
                changed = True
                continue
            address = derived
        else:
            address = derived
            changed = True
        label = item.get("label")
        note = item.get("note")
        accounts.append(
            {
                "address": address,
                "private_key": private_key if private_key.startswith("0x") else "0x" + private_key,
                "label": label if isinstance(label, str) else "",
                "note": note if isinstance(note, str) else "",
            }
        )
    if changed:
        save_accounts(path, accounts)
    return accounts


def save_accounts(path: Path, accounts: List[Dict[str, Any]]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(accounts, handle, indent=2, ensure_ascii=False)


def create_account(network: Network, label: str = "") -> Dict[str, Any]:
    account = Account.create()
    return {
        "address": account.address,
        "private_key": account.key.hex(),
        "label": label,
        "note": f"testnet-only {network.chain} account",
    }


def create_accounts(network: Network, count: int) -> List[Dict[str, Any]]:
    accounts: List[Dict[str, Any]] = []
    timestamp = int(time.time())
    for offset in range(count):
        label = f"{network.chain}_{timestamp}_{offset + 1}"
        account = create_account(network, label=label)
        accounts.append(account)
        print(f"\n=== New {network.name} account ===")
        print(f"Index: {len(accounts)}")
        print(f"Address: {account['address']}")
        print(f"Private key: {account['private_key']}")
    return accounts


def print_accounts(network: Network, accounts: List[Dict[str, Any]]) -> None:
    if not accounts:
        print(f"No saved {network.name} accounts.")
        return
    print(f"\n=== Saved {network.name} accounts ===")
    for index, account in enumerate(accounts, start=1):
        label = account.get("label") or "-"
        print(f"{index}. {account['address']}  (label={label})")
    print("")


def choose_account(
    network: Network,
    accounts: List[Dict[str, Any]],
    index: Optional[int] = None,
) -> Dict[str, Any]:
    if not accounts:
        raise RuntimeError(
            f"No {network.name} account is available. Create one with --new first."
        )
    if index is None:
        return accounts[0]
    if index < 1 or index > len(accounts):
        raise IndexError(f"Invalid index {index}. Expected 1..{len(accounts)}.")
    return accounts[index - 1]


def parse_index_list(value: str) -> List[int]:
    indexes: List[int] = []
    for chunk in value.split(","):
        item = chunk.strip()
        if not item:
            continue
        if "-" in item:
            start_text, end_text = item.split("-", 1)
            if not start_text.strip().isdigit() or not end_text.strip().isdigit():
                raise ValueError(f"Invalid index range: {item}")
            start, end = int(start_text), int(end_text)
            if start > end:
                raise ValueError(f"Invalid index range: {item}")
            indexes.extend(range(start, end + 1))
            continue
        if not item.isdigit():
            raise ValueError(f"Invalid account index: {item}")
        indexes.append(int(item))
    if not indexes:
        raise ValueError("Provide at least one valid account index.")
    deduped: List[int] = []
    seen = set()
    for index in indexes:
        if index not in seen:
            deduped.append(index)
            seen.add(index)
    return deduped


def resolve_recipient_addresses(
    accounts: List[Dict[str, Any]],
    sender_index: int,
    to_indexes: Optional[List[int]],
    to_address: Optional[str],
) -> List[str]:
    recipients: List[str] = []
    if to_address:
        recipients.append(to_address)
    for index in (to_indexes or []):
        if index < 1 or index > len(accounts):
            raise IndexError(f"Invalid recipient index {index}. Expected 1..{len(accounts)}.")
        if index == sender_index:
            continue
        recipients.append(accounts[index - 1]["address"])
    if not recipients:
        recipients.append(accounts[sender_index - 1]["address"])
    deduped: List[str] = []
    seen = set()
    for address in recipients:
        if address.lower() not in seen:
            deduped.append(address)
            seen.add(address.lower())
    return deduped


def fee_fields(client: JsonRpcClient, network: Network) -> Dict[str, int]:
    latest = client.latest_block()
    base_fee = latest.get("baseFeePerGas")
    priority_fee = parse_gwei(network.priority_fee_gwei)
    if base_fee is not None:
        max_fee = hex_int(base_fee) * 2 + priority_fee
        return {
            "maxFeePerGas": max_fee,
            "maxPriorityFeePerGas": priority_fee,
        }
    return {"gasPrice": client.eth_gas_price_wei()}


def base_fee_gwei(value: Any) -> Decimal:
    return Decimal(hex_int(value)) / GWEI


def submit_transfer(
    client: JsonRpcClient,
    network: Network,
    account_data: Dict[str, Any],
    recipient: str,
    value_wei: int,
    nonce: int,
    sequence: int,
    total: int,
) -> Dict[str, Any]:
    account = Account.from_key(account_data["private_key"])
    tx: Dict[str, Any] = {
        "chainId": network.chain_id,
        "nonce": nonce,
        "to": recipient,
        "value": value_wei,
        "gas": DEFAULT_GAS_LIMIT,
        "data": b"",
    }
    tx.update(fee_fields(client, network))
    prefix = f"[{sequence}/{total}] "
    started = time.perf_counter()
    try:
        signed = account.sign_transaction(tx)
        raw_hex = with_0x(signed.raw_transaction.hex())
        tx_hash = client.send_raw_transaction(raw_hex)
    except Exception as exc:
        print(f"{prefix}Submission failed nonce={nonce} to={recipient}: {exc}")
        return {
            "success": False,
            "tx_hash": None,
            "nonce": nonce,
            "recipient": recipient,
            "submission_seconds": None,
            "confirmation_seconds": None,
            "error": str(exc),
        }
    submission_seconds = time.perf_counter() - started
    tx_hash = with_0x(tx_hash)
    print(
        f"{prefix}Submitted nonce={nonce} to={recipient} "
        f"tx_hash={tx_hash} submit_time={submission_seconds:.3f}s"
    )
    return {
        "success": False,
        "tx_hash": tx_hash,
        "nonce": nonce,
        "recipient": recipient,
        "submission_seconds": submission_seconds,
        "submitted_at": time.perf_counter(),
        "confirmation_seconds": None,
        "receipt": None,
        "error": None,
    }


def wait_for_receipt(
    client: JsonRpcClient,
    result: Dict[str, Any],
    network: Network,
    timeout_sec: int,
    poll_sec: int,
) -> Dict[str, Any]:
    tx_hash = result.get("tx_hash")
    if not tx_hash:
        return result
    started = time.monotonic()
    submitted_at = result.get("submitted_at")
    while True:
        receipt = client.transaction_receipt(tx_hash)
        if receipt is not None:
            confirmation_seconds = (
                time.perf_counter() - submitted_at
                if submitted_at is not None
                else time.monotonic() - started
            )
            status = hex_int(receipt.get("status", 0))
            gas_used = hex_int(receipt.get("gasUsed", 0))
            effective_price = hex_int(receipt.get("effectiveGasPrice", 0))
            result["success"] = status == 1
            result["confirmed"] = True
            result["confirmation_seconds"] = confirmation_seconds
            result["receipt"] = receipt
            result["gas_used"] = gas_used
            result["gas_cost_symbol"] = token_amount(gas_used * effective_price)
            print(
                f"  Confirmed nonce={result['nonce']} tx_hash={tx_hash} "
                f"block={receipt.get('blockNumber')} status={status} "
                f"confirm={confirmation_seconds:.3f}s gas={gas_used}"
            )
            return result
        if time.monotonic() - started >= timeout_sec:
            result["error"] = f"receipt timeout after {timeout_sec}s"
            result["confirmed"] = False
            return result
        time.sleep(poll_sec)


def required_balance(
    client: JsonRpcClient,
    network: Network,
    count: int,
    value_wei: int,
) -> int:
    fee = fee_fields(client, network)
    per_tx_fee = fee.get("maxFeePerGas") or fee.get("gasPrice") or 0
    return count * (value_wei + DEFAULT_GAS_LIMIT * per_tx_fee)


def run_batch(
    client: JsonRpcClient,
    network: Network,
    account_data: Dict[str, Any],
    recipients: List[str],
    value_wei: int,
    count: int,
    timeout_sec: int,
    poll_sec: int,
) -> None:
    account = Account.from_key(account_data["private_key"])
    sender = account.address
    balance_wei = client.eth_balance_wei(sender)
    required = required_balance(client, network, count, value_wei)
    print(f"\nSender: {sender}")
    print(f"Balance: {format_amount(token_amount(balance_wei))} {network.symbol}")
    print(f"Required: {format_amount(token_amount(required))} {network.symbol}")
    if balance_wei < required:
        raise RuntimeError(
            f"Insufficient {network.symbol} balance. Fund the address from one of:\n"
            + "\n".join(f"  {name}: {url}" for name, url in network.faucets)
        )

    start_nonce = client.eth_transaction_count(sender)
    total_start = time.perf_counter()
    results: List[Dict[str, Any]] = []
    print(f"\nSubmitting {count} transaction(s) to {len(recipients)} recipient(s)...")
    for offset in range(count):
        recipient = recipients[offset % len(recipients)]
        result = submit_transfer(
            client,
            network,
            account_data,
            recipient,
            value_wei,
            nonce=start_nonce + offset,
            sequence=offset + 1,
            total=count,
        )
        results.append(result)
    submission_seconds = time.perf_counter() - total_start
    submitted = sum(1 for result in results if result.get("tx_hash"))
    print(
        f"\nSubmission phase complete: {submitted}/{count} submitted "
        f"in {submission_seconds:.3f}s"
    )

    print("\nWaiting for receipts...")
    for result in results:
        wait_for_receipt(client, result, network, timeout_sec, poll_sec)
    total_seconds = time.perf_counter() - total_start

    confirmed = sum(1 for result in results if result.get("confirmed"))
    succeeded = sum(1 for result in results if result.get("success"))
    latencies = [
        result["confirmation_seconds"]
        for result in results
        if result.get("confirmation_seconds") is not None
    ]
    gas_cost = sum(
        (result.get("gas_cost_symbol") or Decimal(0))
        for result in results
        if result.get("gas_cost_symbol") is not None
    )
    average = sum(latencies) / len(latencies) if latencies else Decimal("0")

    print("\n=== Batch summary ===")
    print(f"Network: {network.name} ({network.chain_id})")
    print(f"Requested: {count}")
    print(f"Submitted: {submitted}")
    print(f"Confirmed: {confirmed}")
    print(f"Succeeded: {succeeded}")
    print(f"Submission phase latency: {submission_seconds:.3f}s")
    print(f"Total batch latency: {total_seconds:.3f}s")
    if latencies:
        print(f"Average confirmation latency: {average:.3f}s")
        print(f"Min confirmation latency: {min(latencies):.3f}s")
        print(f"Max confirmation latency: {max(latencies):.3f}s")
    else:
        print("Average confirmation latency: N/A")
        print("Min confirmation latency: N/A")
        print("Max confirmation latency: N/A")
    print(f"Throughput (submission TPS): {submitted / submission_seconds:.4f}" if submission_seconds else "Throughput (submission TPS): N/A")
    print(f"Throughput (confirmed TPS): {confirmed / total_seconds:.4f}" if total_seconds else "Throughput (confirmed TPS): N/A")
    print(f"Throughput (successful TPS): {succeeded / total_seconds:.4f}" if total_seconds else "Throughput (successful TPS): N/A")
    print(f"Total gas cost: {format_amount(gas_cost)} {network.symbol}")
    for result in results:
        if not result.get("success"):
            print(
                f"Failed nonce={result.get('nonce')} to={result.get('recipient')} "
                f"tx_hash={result.get('tx_hash')} error={result.get('error')}"
            )


def rpc_test(network: Network, override: Optional[str]) -> None:
    client = connect(network, override)
    block = client.eth_block_number()
    latest = client.latest_block()
    base_fee = latest.get("baseFeePerGas")
    print(f"\n{network.name} RPC test passed")
    print(f"Chain ID: {network.chain_id}")
    print(f"Latest block: {block}")
    if base_fee is not None:
        print(f"Base fee: {format(base_fee_gwei(base_fee), 'f')} gwei")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="LiberSwap live-chain test on Sepolia and Polygon Amoy",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  py evm_chain_test.py --chain sepolia --rpc-test\n"
            "  py evm_chain_test.py --chain polygon --new --new-count 4\n"
            "  py evm_chain_test.py --chain sepolia --send --index 1 "
            "--to-indexes 2,3 --count 6 --amount 0.0001\n"
        ),
    )
    parser.add_argument("--chain", choices=sorted(NETWORKS), help="sepolia or polygon")
    parser.add_argument("--rpc", help="Override the RPC URL for this run")
    parser.add_argument("--rpc-test", action="store_true", help="Test RPC connectivity only")
    parser.add_argument("--new", action="store_true", help="Create and save new account(s)")
    parser.add_argument("--new-count", type=int, default=1, help="Accounts to create with --new")
    parser.add_argument("--list", action="store_true", help="List saved accounts")
    parser.add_argument("--balance", type=int, help="Query balance of a saved account index")
    parser.add_argument("--send", action="store_true", help="Send native transfer(s)")
    parser.add_argument("--index", type=int, help="Sender account index (1-based)")
    parser.add_argument("--count", type=int, default=1, help="Number of transfers")
    parser.add_argument("--amount", default="0.0001", help="Amount per transfer")
    parser.add_argument("--to-indexes", help="Recipient indexes/ranges, e.g. 2,3 or 1-10")
    parser.add_argument("--to-address", help="Explicit recipient address")
    parser.add_argument("--accounts-file", help="Override the saved-account JSON file")
    parser.add_argument("--receipt-timeout", type=int, default=300, help="Seconds to wait for a receipt")
    parser.add_argument("--receipt-poll", type=float, default=5.0, help="Receipt poll interval in seconds")
    return parser


def main(argv: Optional[List[str]] = None, default_chain: str = "sepolia") -> None:
    args = build_parser().parse_args(argv)
    if args.chain is None:
        args.chain = default_chain
    network = get_network(args.chain)
    account_file = Path(args.accounts_file) if args.accounts_file else SCRIPT_DIR / network.default_account_file

    if args.rpc_test:
        rpc_test(network, args.rpc)
        return

    if args.new_count < 1:
        raise ValueError("--new-count must be >= 1")
    if args.count < 1:
        raise ValueError("--count must be >= 1")
    if args.receipt_timeout <= 0:
        raise ValueError("--receipt-timeout must be positive")
    if args.receipt_poll <= 0:
        raise ValueError("--receipt-poll must be positive")

    accounts = load_accounts(account_file)

    if args.new:
        created = create_accounts(network, args.new_count)
        accounts.extend(created)
        save_accounts(account_file, accounts)
        print(f"\nSaved {len(created)} new account(s) to {account_file}")
        if args.list:
            print_accounts(network, accounts)
        return

    if args.list and not (args.send or args.index or args.to_indexes or args.to_address):
        print_accounts(network, accounts)
        return

    if args.balance is not None:
        account = choose_account(network, accounts, args.balance)
        client = connect(network, args.rpc)
        balance = client.eth_balance_wei(account["address"])
        print(f"\n{network.name} balance for {account['address']}:")
        print(f"{format_amount(token_amount(balance))} {network.symbol}")
        return

    if args.send or args.index is not None or args.to_indexes or args.to_address:
        if not accounts:
            raise RuntimeError(
                f"No {network.name} account is available. Run with --new first, then fund it."
            )
        sender_index = args.index if args.index is not None else 1
        sender = choose_account(network, accounts, sender_index)
        value_wei = parse_amount_to_wei(args.amount)
        to_indexes = parse_index_list(args.to_indexes) if args.to_indexes else None
        recipients = resolve_recipient_addresses(
            accounts,
            sender_index,
            to_indexes,
            args.to_address,
        )
        client = connect(network, args.rpc)
        run_batch(
            client,
            network,
            sender,
            recipients,
            value_wei,
            args.count,
            args.receipt_timeout,
            args.receipt_poll,
        )
        return

    build_parser().print_help()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
