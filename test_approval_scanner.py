import unittest

from approval_scanner import (
    APPROVAL_TOPIC,
    RpcError,
    build_log_filter,
    decode_approval_log,
    format_summary,
    owner_topic,
    scan_approvals,
    summarize,
)

OWNER = "0x1111111111111111111111111111111111111111"
SPENDER_A = "0x2222222222222222222222222222222222222222"
SPENDER_B = "0x3333333333333333333333333333333333333333"
TOKEN = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


def make_log(spender=SPENDER_A, allowance=1000, block=100, index=0, token=TOKEN):
    return {
        "address": token,
        "topics": [APPROVAL_TOPIC, owner_topic(OWNER), owner_topic(spender)],
        "data": "0x" + format(allowance, "064x"),
        "blockNumber": hex(block),
        "logIndex": hex(index),
        "transactionHash": "0x" + "cd" * 32,
    }


class DecodeTests(unittest.TestCase):
    def test_decode_fixture_log(self):
        approval = decode_approval_log(make_log(allowance=5000, block=12345, index=7))
        self.assertEqual(approval.token, TOKEN)
        self.assertEqual(approval.owner, OWNER)
        self.assertEqual(approval.spender, SPENDER_A)
        self.assertEqual(approval.allowance, 5000)
        self.assertEqual(approval.block_number, 12345)
        self.assertEqual(approval.log_index, 7)
        self.assertFalse(approval.is_unlimited)
        self.assertFalse(approval.is_revoked)

    def test_unlimited_and_revoked_flags(self):
        unlimited = decode_approval_log(make_log(allowance=2**256 - 1))
        self.assertTrue(unlimited.is_unlimited)
        revoked = decode_approval_log(make_log(allowance=0))
        self.assertTrue(revoked.is_revoked)

    def test_rejects_non_approval_log(self):
        log = make_log()
        log["topics"][0] = "0x" + "00" * 32
        with self.assertRaises(ValueError):
            decode_approval_log(log)

    def test_owner_topic_padding_and_validation(self):
        self.assertEqual(owner_topic(OWNER), "0x" + "0" * 24 + "11" * 20)
        with self.assertRaises(ValueError):
            owner_topic("0x1234")


class FilterTests(unittest.TestCase):
    def test_filter_without_and_with_token(self):
        plain = build_log_filter(OWNER, 10, 20)
        self.assertEqual(plain["fromBlock"], "0xa")
        self.assertEqual(plain["topics"], [APPROVAL_TOPIC, owner_topic(OWNER)])
        self.assertNotIn("address", plain)
        with_token = build_log_filter(OWNER, 10, 20, token=TOKEN.upper())
        self.assertEqual(with_token["address"], TOKEN)
        with self.assertRaises(ValueError):
            build_log_filter(OWNER, 10, 20, token="0x1234")


class ScanTests(unittest.TestCase):
    def test_chunking_covers_range_without_gaps(self):
        calls = []

        def get_logs(start, end):
            calls.append((start, end))
            return [make_log(block=start)] if start == 0 else []

        approvals = scan_approvals(OWNER, 0, 249, get_logs, initial_chunk=100)
        self.assertEqual(calls, [(0, 99), (100, 199), (200, 249)])
        self.assertEqual(len(approvals), 1)

    def test_halves_chunk_on_range_error(self):
        calls = []

        def get_logs(start, end):
            calls.append((start, end))
            if end - start + 1 > 25:
                raise RpcError("block range too large, max 25 blocks")
            return []

        scan_approvals(OWNER, 0, 99, get_logs, initial_chunk=100)
        # 100 -> 50 -> 25 accepted, then 25-sized chunks to the end.
        self.assertEqual(calls[0], (0, 99))
        self.assertEqual(calls[1], (0, 49))
        self.assertIn((0, 24), calls)
        self.assertEqual(calls[-1], (75, 99))

    def test_non_range_error_propagates(self):
        def get_logs(start, end):
            raise RpcError("invalid params")

        with self.assertRaises(RpcError):
            scan_approvals(OWNER, 0, 10, get_logs)

    def test_single_block_range_error_still_raises(self):
        def get_logs(start, end):
            raise RpcError("too many results")

        with self.assertRaises(RpcError):
            scan_approvals(OWNER, 5, 5, get_logs, initial_chunk=1)


class SummarizeTests(unittest.TestCase):
    def test_latest_per_token_spender_wins(self):
        approvals = [
            decode_approval_log(make_log(allowance=1000, block=100)),
            decode_approval_log(make_log(allowance=0, block=200)),  # revoked later
            decode_approval_log(make_log(spender=SPENDER_B, allowance=42, block=150)),
        ]
        rows = summarize(approvals)
        self.assertEqual(len(rows), 2)
        by_spender = {row.spender: row for row in rows}
        self.assertEqual(by_spender[SPENDER_A].allowance, 0)
        self.assertTrue(by_spender[SPENDER_A].is_revoked)
        self.assertEqual(by_spender[SPENDER_B].allowance, 42)

    def test_format_summary_labels(self):
        rows = summarize([
            decode_approval_log(make_log(allowance=2**256 - 1, block=10)),
            decode_approval_log(make_log(spender=SPENDER_B, allowance=0, block=11)),
        ])
        text = format_summary(rows)
        self.assertIn("UNLIMITED", text)
        self.assertIn("0 (revoked)", text)

    def test_format_empty(self):
        self.assertIn("No Approval events", format_summary([]))


if __name__ == "__main__":
    unittest.main()
