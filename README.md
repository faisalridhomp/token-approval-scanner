# token-approval-scanner

Scan ERC-20 `Approval` events for an owner address via
`eth_getLogs`, and summarize the latest allowance per
(token, spender) pair. Pure Python, standard library only.

Allowances `>= 2^255` are labelled `UNLIMITED`, allowance `0` is
labelled `0 (revoked)`.

## Usage

```bash
# most recent 200 blocks, one token contract
python3 approval_scanner.py \
  --rpc https://base-rpc.publicnode.com \
  --owner 0x1111111111111111111111111111111111111111 \
  --token 0x2222222222222222222222222222222222222222 \
  --last-blocks 200 --chunk 100

# explicit range, all tokens (needs an RPC that allows it)
python3 approval_scanner.py --rpc <RPC_URL> --owner 0x... \
  --from-block 10000000 --to-block 10100000
```

Actual output from a local run on 2026-12-23 (placeholder owner/token
addresses, so no events — the point is the scan itself succeeding
against a real public RPC):

```
Scanned blocks 74000133..74000332 for owner 0x1111111111111111111111111111111111111111: 0 Approval event(s)
No Approval events found in the scanned range.
```

## Range limits (the annoying part, handled)

Public RPCs cap `eth_getLogs` in different ways, all observed while
building this: BSC's dataseed answered `limit exceeded` even for
small ranges, publicnode refuses getLogs without a contract
`address` filter (hence `--token`), and some formerly-keyless
endpoints now require an API key. The scanner starts with `--chunk`
blocks per call (default 10,000) and halves the chunk whenever the
RPC rejects a call for range/size reasons, retrying instead of
failing the whole scan. A single-block call that still fails raises
— no silent gaps in the range.

## Tests

```bash
python3 -m unittest -v
```

12 tests, no network: decoding a fixture Approval log,
unlimited/revoked flags, filter construction, gapless chunking,
chunk-halving on range errors, error propagation, and
latest-approval-wins summarization.

## Limitations

- Only sees `Approval` events **inside the scanned range**.
  Approvals granted before `--from-block` are invisible, so a
  narrow scan can miss an old unlimited approval that is still live.
- The summary is "latest event wins", an approximation of the
  current allowance. The ground truth is an
  `allowance(owner, spender)` call per pair, which this tool does
  not make.
- ERC-20 `Approval` only: no ERC-721 `ApprovalForAll`, no Permit2.
- No built-in endpoint list — you supply `--rpc`, because public
  getLogs access is too unreliable to hardcode.
