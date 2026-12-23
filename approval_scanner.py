"""Scan ERC-20 ``Approval`` events for an owner via ``eth_getLogs``.

For each (token contract, spender) pair the *latest* approval in the
scanned range wins, which approximates the current allowance — an
approval later overwritten or revoked (allowance 0) shows as such.

Range limits: many public RPCs cap ``eth_getLogs`` block ranges or
result counts. The scanner starts with a chunk size and, when the RPC
rejects a chunk for range/size reasons, halves the chunk and retries
instead of failing the whole scan.

Honest limits: this only sees approvals emitted as ``Approval``
events inside the scanned range. Approvals granted before
``--from-block`` are invisible, and the true current allowance can
only be confirmed with an ``allowance(owner, spender)`` call per pair.
Standard library only.
"""

import argparse
import json
import re
import sys
import urllib.request
from dataclasses import dataclass

# keccak256("Approval(address,address,uint256)")
APPROVAL_TOPIC = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
UNLIMITED_THRESHOLD = 2**255  # allowances this large are effectively unlimited

_RANGE_ERROR_HINTS = (
    "range", "too large", "too many", "limit", "exceed", "max block",
    "block range", "response size", "more than",
)


@dataclass
class Approval:
    token: str
    owner: str
    spender: str
    allowance: int
    block_number: int
    log_index: int
    tx_hash: str = ""

    @property
    def is_unlimited(self) -> bool:
        return self.allowance >= UNLIMITED_THRESHOLD

    @property
    def is_revoked(self) -> bool:
        return self.allowance == 0


def _topic_to_address(topic: str) -> str:
    text = topic[2:] if topic[:2].lower() == "0x" else topic
    if not re.fullmatch(r"[0-9a-fA-F]{64}", text):
        raise ValueError(f"invalid topic: {topic!r}")
    return "0x" + text[-40:].lower()


def owner_topic(owner: str) -> str:
    text = owner[2:] if owner[:2].lower() == "0x" else owner
    if not re.fullmatch(r"[0-9a-fA-F]{40}", text):
        raise ValueError(f"invalid owner address: {owner!r}")
    return "0x" + "0" * 24 + text.lower()


def decode_approval_log(log: dict) -> Approval:
    """Decode one eth_getLogs entry for an ERC-20 Approval event."""
    topics = log.get("topics") or []
    if len(topics) != 3 or topics[0].lower() != APPROVAL_TOPIC:
        raise ValueError(f"not an Approval log: topics={topics!r}")
    data = log.get("data", "0x")
    allowance = int(data, 16) if data not in ("0x", "") else 0
    return Approval(
        token=(log.get("address") or "").lower(),
        owner=_topic_to_address(topics[1]),
        spender=_topic_to_address(topics[2]),
        allowance=allowance,
        block_number=int(log.get("blockNumber", "0x0"), 16),
        log_index=int(log.get("logIndex", "0x0"), 16),
        tx_hash=log.get("transactionHash", ""),
    )


class RpcError(RuntimeError):
    pass


def rpc_call(endpoint: str, method: str, params: list, timeout: float = 30.0,
             opener=None):
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode("utf-8")
    request = urllib.request.Request(
        endpoint, data=body,
        headers={"Content-Type": "application/json",
                 "User-Agent": "token-approval-scanner/1.0"},
    )
    open_fn = opener or urllib.request.urlopen
    with open_fn(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if isinstance(payload, dict) and payload.get("error"):
        error = payload["error"]
        message = error.get("message", str(error)) if isinstance(error, dict) else str(error)
        raise RpcError(message)
    return payload.get("result")


def _is_range_error(exc: Exception) -> bool:
    text = str(exc).lower()
    return any(hint in text for hint in _RANGE_ERROR_HINTS)


def scan_approvals(owner: str, from_block: int, to_block: int, get_logs,
                   initial_chunk: int = 10_000) -> list[Approval]:
    """Collect Approval logs in [from_block, to_block] via ``get_logs``.

    ``get_logs(from_block, to_block) -> list[dict]`` performs one
    eth_getLogs call. On range/size RPC errors the chunk is halved
    and retried; other errors propagate. A single-block chunk that
    still fails re-raises — no silent gaps.
    """
    if from_block > to_block:
        raise ValueError("from_block must be <= to_block")
    approvals: list[Approval] = []
    chunk = max(1, initial_chunk)
    start = from_block
    while start <= to_block:
        end = min(start + chunk - 1, to_block)
        try:
            logs = get_logs(start, end)
        except Exception as exc:
            if chunk > 1 and _is_range_error(exc):
                chunk = max(1, chunk // 2)
                continue
            raise
        approvals.extend(decode_approval_log(log) for log in logs)
        start = end + 1
    return approvals


def summarize(approvals: list[Approval]) -> list[Approval]:
    """Latest approval per (token, spender), newest first."""
    latest: dict[tuple[str, str], Approval] = {}
    for approval in approvals:
        key = (approval.token, approval.spender)
        current = latest.get(key)
        if current is None or (
            (approval.block_number, approval.log_index)
            > (current.block_number, current.log_index)
        ):
            latest[key] = approval
    return sorted(
        latest.values(),
        key=lambda a: (a.block_number, a.log_index),
        reverse=True,
    )


def build_log_filter(owner: str, start: int, end: int,
                     token: str | None = None) -> dict:
    """eth_getLogs filter for Approval events of ``owner``.

    Some public RPCs refuse getLogs without a contract ``address``
    filter; pass ``token`` to restrict the scan to one ERC-20.
    """
    log_filter = {
        "fromBlock": hex(start),
        "toBlock": hex(end),
        "topics": [APPROVAL_TOPIC, owner_topic(owner)],
    }
    if token:
        text = token[2:] if token[:2].lower() == "0x" else token
        if not re.fullmatch(r"[0-9a-fA-F]{40}", text):
            raise ValueError(f"invalid token address: {token!r}")
        log_filter["address"] = "0x" + text.lower()
    return log_filter


def format_summary(rows: list[Approval]) -> str:
    if not rows:
        return "No Approval events found in the scanned range."
    lines = [f"{'Token':<44} {'Spender':<44} {'Allowance':>24}  Block"]
    lines.append("-" * 124)
    for row in rows:
        if row.is_revoked:
            allowance = "0 (revoked)"
        elif row.is_unlimited:
            allowance = "UNLIMITED"
        else:
            allowance = f"{row.allowance:,}"
        lines.append(
            f"{row.token:<44} {row.spender:<44} {allowance:>24}  {row.block_number}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan ERC-20 Approval events for an owner address."
    )
    parser.add_argument("--rpc", required=True, help="JSON-RPC endpoint URL")
    parser.add_argument("--owner", required=True, help="owner address to scan")
    parser.add_argument("--token", default=None,
                        help="only scan this ERC-20 contract (some public RPCs "
                             "require an address filter for eth_getLogs)")
    parser.add_argument("--from-block", type=int, default=None)
    parser.add_argument("--to-block", type=int, default=None,
                        help="default: latest block")
    parser.add_argument("--last-blocks", type=int, default=None,
                        help="scan the most recent N blocks "
                             "(instead of --from-block/--to-block)")
    parser.add_argument("--chunk", type=int, default=10_000,
                        help="initial eth_getLogs chunk size in blocks")
    args = parser.parse_args(argv)

    if args.last_blocks is not None and (
            args.from_block is not None or args.to_block is not None):
        parser.error("--last-blocks cannot be combined with --from-block/--to-block")
    if args.last_blocks is None and args.from_block is None:
        parser.error("give --from-block (optionally --to-block) or --last-blocks")

    try:
        owner_topic(args.owner)  # validate early, before any RPC call
        if args.last_blocks is not None:
            if args.last_blocks < 1:
                raise ValueError("--last-blocks must be >= 1")
            to_block = int(rpc_call(args.rpc, "eth_blockNumber", []), 16)
            from_block = max(0, to_block - args.last_blocks + 1)
        else:
            from_block = args.from_block
            to_block = args.to_block
            if to_block is None:
                to_block = int(rpc_call(args.rpc, "eth_blockNumber", []), 16)

        def get_logs(start: int, end: int):
            return rpc_call(
                args.rpc, "eth_getLogs",
                [build_log_filter(args.owner, start, end, token=args.token)],
            ) or []

        approvals = scan_approvals(
            args.owner, from_block, to_block, get_logs,
            initial_chunk=args.chunk,
        )
    except (ValueError, RpcError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # network/HTTP failures: say so, exit non-zero
        print(f"error: RPC request failed: {exc}", file=sys.stderr)
        return 2

    print(f"Scanned blocks {from_block}..{to_block} for owner "
          f"{args.owner.lower()}: {len(approvals)} Approval event(s)")
    print(format_summary(summarize(approvals)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
