"""
methodology.py - Why the risk model looks the way it does (FR3 justification).

Shown on the Risk Model page ("Methodology & references") and summarised in
docs/THESIS_GUIDE.md section 3.1. Keep both in step when the model changes.

The weights are expert-set, not fitted to data: every value is published, can be
changed by an administrator, and its effect is measured on the Reports page
(re-prioritisation, KEV recall, before/after risk).
"""

REFERENCES = [
    {"key": "CVSS", "cite": "FIRST (2019). Common Vulnerability Scoring System v3.1: Specification Document. "
                            "Forum of Incident Response and Security Teams.",
     "url": "https://www.first.org/cvss/v3.1/specification-document",
     "use": "Technical severity (S). The specification describes the Base score as intrinsic severity and "
            "expects consumers to add environmental and threat context, which this model does."},
    {"key": "EPSS", "cite": "Jacobs, J., Romanosky, S., Edwards, B., Adjerid, I. and Roytman, M. (2021). Exploit "
                            "Prediction Scoring System (EPSS). Digital Threats: Research and Practice, 2(3). "
                            "FIRST EPSS model and API.",
     "url": "https://www.first.org/epss/",
     "use": "Exploitation (X) for CVEs not in KEV: the probability of exploitation activity in the next 30 days."},
    {"key": "KEV", "cite": "CISA. Known Exploited Vulnerabilities Catalog. Cybersecurity and Infrastructure "
                           "Security Agency.",
     "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
     "use": "Strongest exploitation evidence (X = 1.0) and guard-rails R1 and R2."},
    {"key": "BOD 22-01", "cite": "CISA (2021). Binding Operational Directive 22-01: Reducing the Significant Risk "
                                 "of Known Exploited Vulnerabilities.",
     "url": "https://www.cisa.gov/news-events/directives/bod-22-01-reducing-significant-risk-known-exploited-vulnerabilities",
     "use": "Requires KEV entries to be remediated within fixed deadlines ahead of other work; basis for R1 and R2."},
    {"key": "SSVC", "cite": "CISA (2022). Stakeholder-Specific Vulnerability Categorization (SSVC) Guide; based on "
                            "Spring, J. et al., Carnegie Mellon University Software Engineering Institute.",
     "url": "https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc",
     "use": "Decision points Exploitation, Technical Impact, Automatable and Mission & Well-being map to "
            "X, S, E and B: the model is a numeric, explainable variant of the same idea."},
    {"key": "NIST SP 800-40r4", "cite": "Souppaya, M. and Scarfone, K. (2022). NIST SP 800-40 Rev. 4: Guide to "
                                        "Enterprise Patch Management Planning: Preventive Maintenance for Technology. "
                                        "National Institute of Standards and Technology.",
     "url": "https://doi.org/10.6028/NIST.SP.800-40r4",
     "use": "Risk-based patch prioritisation by asset importance, defined maintenance time frames (the SLA per "
            "priority) and mitigation when a patch cannot be applied (verified controls)."},
]

WEIGHTS = [
    ("S", "Technical severity", 40, ["CVSS", "SSVC"],
     "Largest single part because a flaw's impact is a precondition for harm and CVSS is the shared scale of NVD "
     "and every scanner. Kept below half: CVSS 10 alone gives 40 points, under the P3 threshold of 50, so a "
     "finding only reaches P1 or P2 when context or threat evidence agrees (CVSS is severity, not risk)."),
    ("B", "Business impact", 20, ["SSVC", "NIST SP 800-40r4"],
     "Second largest context factor: NIST SP 800-40r4 and the SSVC Mission & Well-being decision point both rank "
     "by what the asset supports. max(criticality, data sensitivity) avoids counting the same concern twice; the "
     "environment multiplier lowers test, development and lab systems."),
    ("E", "Exposure", 12, ["SSVC"],
     "Reachability: the Exposure decision point of the SEI SSVC deployer tree and CISA's Automatable. "
     "Smaller than B because exposure also drives guard-rail R1 and the WAF control. Levels step by roughly a third (1.0, 0.67, 0.33); Isolated is 0.08, not zero, because "
     "air gaps are bridged by removable media and admin access."),
    ("X", "Exploitation", 18, ["KEV", "EPSS", "SSVC"],
     "Evidence of real attack is the strongest predictor that a finding matters: only a small share of published "
     "CVEs is ever exploited (EPSS research). KEV = 1.0; EPSS tiers (≥50%, 10–50%, 1–10%, <1%) map to 0.83, 0.61, "
     "0.33 and 0.17, the same values as exploit maturity (High, Functional, PoC, Unproven), so CVEs and synthetic "
     "vulnerabilities share one scale."),
    ("A", "Access & targeting", 10, ["Mentor feedback"],
     "Mentor feedback: who uses the device matters. max(privilege, owner-role targeting) reflects that "
     "administrators and executives are targeted more (phishing, whaling). Smallest weight because it is the "
     "most subjective input."),
]

WEIGHTS_SUMMARY = ("Together: technical severity 40, threat evidence 18 and context 42 (B + E + A). Threat and "
                   "context (60) outweigh CVSS (40), which is the hypothesis the evaluation tests.")

CONTROLS_NOTE = ("Verified controls deduct up to 8 points (EDR 3, segmentation 3 on internal assets, WAF 4 on web "
                 "ports of exposed assets). NIST SP 800-40r4 treats mitigation as the fallback when patching must "
                 "wait, so a control lowers the score but never removes the finding. The cap of 8 is below the "
                 "smallest gap between priority thresholds (10 points, P3 50 to P2 60), so controls can move a "
                 "finding by at most one band, and guard-rails are applied after the deduction, so a control can "
                 "never hide a known-exploited vulnerability. Only verified controls count: a claimed control is an "
                 "evidence gap.")

RULES = [
    ("R1", "CISA KEV on an Internet-facing or DMZ asset: at least 90", ["KEV", "BOD 22-01"],
     "Exploited in the wild and reachable by the attacker is the highest-likelihood case. BOD 22-01 sets fixed "
     "deadlines for KEV items; 90 places them at the top of P1 whatever the other factors are."),
    ("R2", "CISA KEV on any other asset: at least 75", ["KEV", "BOD 22-01"],
     "Every KEV finding is P1 (7-day SLA), in line with BOD 22-01 which puts KEV remediation ahead of other "
     "work. Internal KEV findings rank below exposed ones because of R1."),
    ("R3", "Informational (CVSS 0): at most 15", ["CVSS"],
     "No security impact to prioritise; context alone must not turn an informational note into work."),
    ("R4", "CVSS below 4 and not in KEV: at most 55", ["CVSS", "SSVC"],
     "Context can raise a low-severity flaw to P3 but not to P2 or P1 without exploitation evidence, so asset "
     "context cannot overwhelm the technical facts (SSVC: technical impact still gates the decision)."),
]

BANDS_NOTE = ("Priority thresholds (P1 ≥ 75, P2 ≥ 60, P3 ≥ 50) and SLAs (7, 30, 60, 90 days) are the defined "
              "maintenance time frames NIST SP 800-40r4 asks organisations to set; they are common practice values "
              "and can be changed under Model settings.")
