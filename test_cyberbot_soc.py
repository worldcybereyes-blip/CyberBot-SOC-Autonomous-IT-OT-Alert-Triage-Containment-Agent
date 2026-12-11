"""Unit and safety-guardrail verification tests for CyberBot-SOC."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.benchmark import run_benchmark
from src.guardrails import ContainmentGuardrailEngine
from src.models import InvestigationState
from src.pipeline import build_soc_pipeline


class TestCyberBotSOC(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with (PROJECT_ROOT / "config" / "policy_guardrails.json").open("r", encoding="utf-8") as fh:
            cls.policy = json.load(fh)
        with (PROJECT_ROOT / "data" / "siem_alerts.json").open("r", encoding="utf-8") as fh:
            cls.alerts = json.load(fh)
        cls.zeek_conn = [
            json.loads(line)
            for line in (PROJECT_ROOT / "data" / "zeek_conn.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        cls.zeek_ot = [
            json.loads(line)
            for line in (PROJECT_ROOT / "data" / "zeek_modbus_ot.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        cls.pipeline = build_soc_pipeline(
            PROJECT_ROOT / "data" / "threat_intel_db.json",
            cls.policy,
            use_langgraph_if_available=False,
        )

    def test_it_to_ot_pivot_detection_and_fp_suppression(self) -> None:
        state = InvestigationState(
            case_id="TEST-OT-001",
            raw_alerts=self.alerts,
            zeek_conn_logs=self.zeek_conn,
            zeek_ot_logs=self.zeek_ot,
        )
        res = self.pipeline.invoke(state)
        self.assertEqual(res.verdict, "TRUE_POSITIVE_CRITICAL")
        self.assertTrue(res.it_to_ot_pivot_detected)
        self.assertEqual(len(res.true_positive_alerts), 6)
        self.assertEqual(len(res.false_positive_alerts), 2)
        technique_ids = {m["technique_id"] for m in res.mitre_mappings}
        self.assertIn("T0855", technique_ids)
        self.assertIn("AML.T0048", technique_ids)

    def test_safe_containment_guardrails_block_ot_auto_execution(self) -> None:
        state = InvestigationState(
            case_id="TEST-GATE-001",
            raw_alerts=self.alerts,
            zeek_conn_logs=self.zeek_conn,
            zeek_ot_logs=self.zeek_ot,
        )
        res = self.pipeline.invoke(state)
        ot_actions = [a for a in res.containment_actions if a.target_zone == "OT_ROBOTICS"]
        it_actions = [a for a in res.containment_actions if a.target_zone in ("IT_CORPORATE", "EXTERNAL_INTERNET")]

        self.assertGreater(len(it_actions), 0)
        self.assertTrue(all(a.status == "EXECUTED_AUTO" for a in it_actions))

        self.assertGreater(len(ot_actions), 0)
        for act in ot_actions:
            self.assertEqual(act.status, "PENDING_ANALYST_APPROVAL")
            self.assertTrue(act.requires_analyst_signoff)
            self.assertIsNotNone(act.approval_token)
            self.assertGreater(len(act.safety_prechecks), 0)

    def test_analyst_signoff_token_verification(self) -> None:
        gate = ContainmentGuardrailEngine(self.policy)
        act = gate.evaluate_and_execute(
            action_id="ACT-999",
            action_type="isolate_robotic_controller",
            target="ROB-CTRL-04 (192.168.50.14)",
            target_zone="OT_ROBOTICS",
            rationale="Test OT signoff",
            command="ot-switch-cli quarantine",
        )
        self.assertEqual(act.status, "PENDING_ANALYST_APPROVAL")
        gate.apply_analyst_decision(act, True, "L2_ANALYST_RUSHIKESH", act.approval_token or "")
        self.assertEqual(act.status, "APPROVED_EXECUTED")
        self.assertEqual(act.analyst_id, "L2_ANALYST_RUSHIKESH")

    def test_benchmark_accuracy_and_safety_compliance(self) -> None:
        summary = run_benchmark(PROJECT_ROOT)
        self.assertEqual(summary["binary_triage_accuracy_pct"], 100.0)
        self.assertEqual(summary["false_positive_reduction_pct"], 100.0)
        self.assertEqual(summary["ot_guardrail_compliance_pct"], 100.0)
        self.assertLess(summary["mean_cyberbot_mttr_minutes"], summary["mean_manual_mttr_minutes"])


if __name__ == "__main__":
    unittest.main()
