import unittest
from nbrain_otel_genai.tracer import GenAiHashChainedLedger, redact_mena_pii


class TestOtelGenAiAudit(unittest.TestCase):
    def test_redacts_saudi_uae_egypt_pii_and_seals_hash_chain(self):
        raw = "Transfer to SA0380000000608010167519 for Saudi ID 1000000008 and UAE 784-1995-1234567-1"
        scrubbed, count = redact_mena_pii(raw)
        self.assertEqual(count, 3)
        self.assertNotIn("1000000008", scrubbed)
        self.assertIn("[REDACTED_SAUDI_IBAN]", scrubbed)

        ledger = GenAiHashChainedLedger()
        ledger.record_agent_span("gemini", "gemini-4-carbon", "chat", raw, "Validated invoice", 42, 18, "zatca_verify")
        ledger.record_agent_span("anthropic", "claude-4", "tool_call", "Egypt ID 29901011234567", "Done", 20, 10)
        self.assertTrue(ledger.verify_integrity())

        # Tamper with first span and verify chain detects mutation immediately
        ledger.entries[0]["attributes"]["gen_ai.usage.output_tokens"] = 9999
        self.assertFalse(ledger.verify_integrity())


if __name__ == "__main__":
    unittest.main()
