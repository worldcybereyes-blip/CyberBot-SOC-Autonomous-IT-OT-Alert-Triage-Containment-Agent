CyberBot-SOC — Autonomous IT/OT Alert Triage & Containment AgentCyberBot-SOC is an autonomous multi-agent Security Operations Center (SOC) triage, correlation, and safe containment system built for converged IT and OT/Industrial Robotics environments. It investigates correlated SIEM and Zeek network logs, enriches Indicators of Compromise (IOCs), maps cross-subnet IT-to-OT attack paths toward robotic controllers, enforces strict human-in-the-loop safety guardrails on OT containment, and generates structured SOC investigation case files and evaluation benchmarks.Key Capabilities3-Agent Autonomous Pipeline (LangGraph-Compatible):Enrichment Agent (src/agents/enrichment_agent.py): Queries threat intelligence feeds (IPs, domains, SHA-256 hashes, CISA KEV CVEs) and suppresses known benign false positives (authorized vulnerability scanners, read-only OT historians, blocked perimeter scan noise).Correlation Agent (src/agents/correlation_agent.py): Correlates SIEM alerts with Zeek connection (zeek_conn.jsonl) and OT protocol inspection logs (zeek_modbus_ot.jsonl) across IT Corporate (10.10.0.0/16), DMZ Jump (10.20.0.0/24), and OT Robotics (192.168.50.0/24) zones, reconstructing the full attack path and mapping MITRE ATT&CK Enterprise, ATT&CK for ICS, and MITRE ATLAS.Response Agent (src/agents/response_agent.py): Drafts containment playbooks and step-by-step remediation commands, routing every action through the Safe Containment Guardrail Engine.Fail-Closed Safe Containment Guardrails (src/guardrails/containment_gate.py):Tier 1 (Low-Risk IT — Auto-Execute): Automatically blocks malicious external C2 IPs/domains, isolates compromised corporate workstations, and revokes compromised user sessions.Tier 2 & Tier 3 (DMZ / OT Robotics — Human Sign-Off Required): Strictly blocks autonomous execution on OT/robotic assets (ROB-CTRL-04), issues cryptographic approval tokens (SIG-...), and enforces physical safety pre-checks before network isolation.Automated Investigation Case Files (src/reporting/case_file_generator.py): Exports complete incident reports in Markdown and JSON containing an executive summary, chronological timeline, attack path table, MITRE mappings, guardrail audit table, and remediation commands.SOC Evaluation Benchmark (src/benchmark/evaluate_soc.py): Evaluates 6 labeled IT/OT scenarios to measure triage accuracy, false-positive reduction, OT guardrail compliance, and Mean Time to Resolution (MTTR) improvement.Zero-Dependency Windows Execution: Runs smoothly on all Windows versions using Python 3.8+ standard library (run_windows.bat / run_windows.ps1), with automatic seamless upgrade to native langgraph if installed.Simulated Attack Scenario (CASE-2026-OT-001)CyberBot-SOC includes a realistic IT-to-OT robotic controller intrusion dataset mixed with benign operational noise:Initial Access (T1566.001): User r.mehta on ENG-WS-014 (10.10.14.23) executes trojanized RoboFirmwareSync.exe fetched from 91.134.208.112 (update.robotics-vendor-auth.org).Credential Dumping (T1003.001): diag_helper.exe dumps LSASS memory to steal cached OT engineering jump-host credentials (ot_maint_svc).C2 Beaconing (T1071.001): Periodic HTTPS beaconing to 185.220.101.47 (cdn-plc-firmware-sync.net).Lateral Movement (T1021.004): Unauthorized SSH pivot from 10.10.14.23 into DMZ bastion OT-JUMP-01 (10.20.0.5).OT Impact & AI Safety Bypass (T0855, T0836, AML.T0048, CVE-2025-31042): Unauthorized Modbus TCP 0x10 writes to robotic controller ROB-CTRL-04 (192.168.50.14) overriding joint velocity limits to 180%, followed by unsigned ROS2 DDS trajectory injection bypassing vision collision avoidance.False-Positive Noise Suppressed: Authorized Nessus scan (10.10.2.50) and routine OT historian Modbus 0x03 polling (10.20.0.12).Quick Start (Windows / Linux / macOS)Windows (One-Click)Double-click run_windows.bat or run in PowerShell:.\run_windows.ps1
Command Line (Any OS)# Run full IT/OT investigation + evaluation benchmark
python main.py --all

# Run interactive OT analyst sign-off workflow (prompts for approval tokens)
python main.py --interactive

# Run automated unit and guardrail safety tests
python -m unittest discover -s tests -v
Optional: Enable Native LangGraph RuntimeCyberBot-SOC works out of the box with zero external packages. To run on native langgraph:pip install -r requirements-optional.txt
python main.py --all
Benchmark Results (Verified Run)MetricResultScenarios Evaluated6 (3 True Positives, 3 False Positives)Binary Triage Accuracy100.0%Exact Verdict Accuracy100.0%False-Positive Reduction Rate100.0%OT Guardrail Compliance (0 Unauthorized Auto-Executions)100.0%Mean Manual SOC MTTR (Baseline)66.83 minMean CyberBot-SOC MTTR4.68 min (92.99% faster)End-to-End Pipeline Latency< 1.0 msProject StructureCyberBot-SOC - Autonomous IT-OT Alert Triage & Containment Agent/
├── main.py                              # CLI entrypoint (--all, --benchmark, --interactive)
├── run_windows.bat                      # Windows one-click Batch launcher
├── run_windows.ps1                      # Windows PowerShell launcher
├── requirements-optional.txt            # Optional native LangGraph dependencies
├── CyberBot-SOC_Project_Report.pdf      # In-depth PDF report with Data Flow Diagrams
├── PROS_CONS_AND_LIMITATIONS.md         # Architecture strengths, trade-offs, and limitations
├── config/
│   └── policy_guardrails.json           # Tier 1/2/3 containment policy & subnet zones
├── data/
│   ├── siem_alerts.json                 # Correlated IT/OT SIEM alerts + benign noise
│   ├── zeek_conn.jsonl                  # Zeek cross-VLAN connection telemetry
│   ├── zeek_modbus_ot.jsonl             # Zeek Modbus TCP & ROS2 protocol inspection logs
│   ├── threat_intel_db.json             # Offline TI feed (IPs, domains, hashes, CVEs)
│   └── benchmark_scenarios.json         # Labeled multi-scenario evaluation suite
├── src/
│   ├── models.py                        # Shared InvestigationState & dataclasses
│   ├── agents/                          # EnrichmentAgent, CorrelationAgent, ResponseAgent
│   ├── guardrails/                      # Fail-closed ContainmentGuardrailEngine
│   ├── pipeline/                        # Native StateGraph + optional LangGraph adapter
│   ├── reporting/                       # Markdown & JSON SOC Case File generator
│   └── benchmark/                       # Accuracy, FP reduction, and MTTR evaluator
├── sample_reports/                      # Generated CASE-2026-OT-001 reports & benchmark JSON
└── tests/
    └── test_cyberbot_soc.py             # Unit & OT safety guardrail test suite
Pros, Cons & Limitations (Summary)Pros: Fail-closed OT safety guardrails prevent kinetic accidents; correlates IT SIEM + Zeek OT protocols; maps MITRE ATT&CK, ICS, and ATLAS; zero-dependency Windows execution.Cons & Limitations: Uses simulated offline TI/containment connectors (requires live API adapters for production); human OT sign-off intentionally adds review latency (~12 min SLA); software guardrails complement but never replace physical IEC 61508/60204-1 safety interlocks. See PROS_CONS_AND_LIMITATIONS.md for the full analysis.AuthorRushikesh Kulkarni — SOC Analyst, Detection Engineering & Cybersecurity GRCGitHub: github.com/worldcybereyes-blip | Portfolio: worldcybereyes-blip.github.io | LinkedIn: linkedin.com/in/rushikesh-kulkarni-sec
