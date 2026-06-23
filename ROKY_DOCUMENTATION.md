# ROKY: Project Documentation

## Abstract
The ROKY project presents a next-generation, hybrid Intrusion Detection and Prevention System (IDPS) that integrates a blazing-fast Machine Learning pipeline with a robust rules-based engine and Generative AI analysis. Modern cybersecurity faces a constant trade-off between inspection speed and detection accuracy. ROKY addresses this by employing a novel 3-Stage Hierarchical ML Pipeline (Binary → Category → Specific Attack) trained on the **CIC-IDS2018** dataset, combined with Stateful Packet Inspection (SPI) and Deep Packet Inspection (DPI) operating within a dynamic Rate Limiter. The system incorporates the **MITRE ATT&CK** framework to accurately categorize and explain threats. Development strictly adhered to professional software engineering standards, utilizing **IEEE 830** for Software Requirements Specification (Functional and Non-Functional Requirements), **IEEE 829** for rigorous software testing, and **UML 2.5** for architectural design and flowcharts. The result is a highly scalable, AI-augmented security platform powered by Google's Gemini 2.5 Flash, capable of real-time threat mitigation with an intuitive, glassmorphic dashboard for security analysts.

## Acknowledgment
We would like to express our deepest gratitude to our project advisors, professors, and peers who provided invaluable guidance, feedback, and support throughout the development of the ROKY system. We also acknowledge the open-source cybersecurity community for providing foundational datasets (CIC-IDS2018) and signature rulesets (Emerging Threats and Snort) that made the training and evaluation of our complex Machine Learning and IPS models possible.

## List of Figures
1. **Figure 5.1:** DFD Level 0 - Context Diagram (UML 2.5 Compliant)
2. **Figure 5.2:** DFD Level 1 - System Decomposition (UML 2.5 Compliant)
3. **Figure 5.3:** 3-Stage ML Pipeline Architecture (Gatekeeper → Analyst → Specialist)
4. **Figure 6.1:** Dark Glassmorphic Dashboard and Live Monitoring Interface UI
5. **Figure 6.2:** IPS Engine State Machine Workflow

## List of Tables
1. **Table 2.1:** Top 10 Market Solutions Comparative Analysis
2. **Table 4.1:** Functional Requirements (IEEE 830)
3. **Table 4.2:** Non-Functional Requirements (IEEE 830)
4. **Table 5.1:** SQLite Core Database Schema and Encryption Strategies
5. **Table 7.1:** Software Test Plan Scenarios (IEEE 829)

## Abbreviations
*   **AES:** Advanced Encryption Standard
*   **AI:** Artificial Intelligence
*   **DPI:** Deep Packet Inspection
*   **IDPS:** Intrusion Detection and Prevention System
*   **IDS:** Intrusion Detection System
*   **IEEE:** Institute of Electrical and Electronics Engineers
*   **IPS:** Intrusion Prevention System
*   **ML:** Machine Learning
*   **RF:** Random Forest
*   **SPI:** Stateful Packet Inspection
*   **SRS:** Software Requirements Specification
*   **UML:** Unified Modeling Language

---

## Chapter 1 - Introduction

### 1.1 Motivation
This chapter provides a comprehensive overview of the ROKY project, establishing the critical context, motivation, and fundamental objectives driving the development of this next-generation hybrid Intrusion Detection and Prevention System (IDPS). In an era where cyber threats are becoming increasingly sophisticated, traditional security measures often force a dangerous compromise between deep inspection accuracy and high-speed network throughput. This chapter outlines how ROKY directly confronts this core problem by introducing a novel, 3-Stage Hierarchical Machine Learning pipeline (comprising the Gatekeeper, the Analyst, and the Specialist models). We detail how ROKY leverages this pipeline alongside a robust rules-based engine—capable of Deep Packet Inspection (DPI), Stateful Packet Inspection (SPI), and dynamic rate limiting—to proactively manage computational resources and mitigate threats in real-time. Furthermore, the chapter introduces ROKY's cutting-edge integration with generative AI (Google's Gemini 2.5 Flash), which translates complex network anomalies into actionable, plain-English intelligence mapped directly to the MITRE ATT&CK framework. Finally, this chapter defines the precise scope of the system, the technical and hardware constraints navigated during development, and the strict adherence to professional engineering standards, including IEEE 830 for requirements specification and IEEE 829 for rigorous software testing, which guided the entire lifecycle of the project.

### 1.2 The Trade-off Between Speed and Accuracy
Security systems often face a compromise: performing deep, comprehensive analysis on network packets takes time, which can introduce latency and bottleneck network traffic. Conversely, fast, superficial checks might miss sophisticated, multi-vector attacks. ROKY addresses this through a hierarchical filtering approach.

### 1.3 Proactive Resource Management
By filtering the majority of normal traffic through an ultra-fast Stage 1 Binary Classifier (The Gatekeeper), ROKY dynamically allocates heavy computational resources (like deep categorization and AI analysis) only to anomalous flows, optimizing both speed and accuracy.

### 1.4 Problem Statement
As enterprise networks continue to scale in both bandwidth and complexity, the cybersecurity industry faces a critical bottleneck: the inability of current Intrusion Detection and Prevention Systems (IDPS) to balance deep packet analysis with high-speed throughput. Traditional signature-based systems are inherently reactive, remaining entirely blind to novel, "zero-day" exploits until a signature patch is manually developed and deployed. Conversely, modern anomaly-based machine learning systems often generate an overwhelming volume of false positives, misclassifying benign spikes in network traffic as malicious activity. 

This technological deficiency creates a secondary, equally severe problem: "Alert Fatigue." Security Operations Center (SOC) analysts are routinely inundated with thousands of cryptic, contextless alerts daily. When an attack does occur, analysts are forced to manually parse raw packet captures and disjointed log files to determine the nature, severity, and origin of the threat. This manual triage significantly delays critical incident response times, transforming what should be rapid threat mitigation into a slow, forensic autopsy of an ongoing breach. Therefore, there is an urgent need for an automated, hybrid system capable of fast, accurate, and self-explaining threat detection.

### 1.5 Objectives
The primary goal of the ROKY project is to design and develop a highly responsive, intelligent Intrusion Detection and Prevention System that overcomes the limitations of legacy security solutions. To achieve this overarching goal, the development lifecycle was driven by several core system-level objectives that blend academic rigor with advanced technical implementations:

1.  **Develop a Hybrid Detection and Prevention Engine:** Architect a system that seamlessly merges the predictive capabilities of Machine Learning anomaly detection with the deterministic reliability of traditional rules-based engines. Specifically, ROKY must actively mitigate threats in real-time utilizing Deep Packet Inspection (DPI) and Stateful Packet Inspection (SPI) against Snort and Emerging Threats (ET) signatures, alongside dynamic IP shunning.
2.  **Ensure High-Speed Performance via Hierarchical ML:** Implement a specialized 3-stage machine learning pipeline (comprising The Gatekeeper, The Analyst, and The Specialist) designed to rapidly filter benign traffic. Trained on the rigorous CIC-IDS2018 dataset and utilizing Mutual Information for feature selection, the system guarantees minimal network latency by allocating heavy computational analysis only to genuinely suspicious flows.
3.  **Implement Standardized Contextual Threat Intelligence:** Eradicate the ambiguity of raw security logs by automatically mapping all detected anomalies and IPS signature hits to the globally recognized **MITRE ATT&CK** framework, providing security teams with immediate context regarding the attacker's tactics and techniques.
4.  **Integrate Generative Artificial Intelligence as a Cyber Assistant:** Embed Google's advanced **Gemini 2.5 Flash** Large Language Model into the system to act as an interactive ROKY Cyber Assistant. This objective aims to drastically reduce SOC analyst burnout by translating complex, cryptic network anomalies into clear, natural-language incident summaries and offering an in-app chat for real-time forensics.
5.  **Maintain Professional Software Engineering Compliance and Security:** Ensure the system's reliability by strictly documenting and testing the software against established industry standards (**IEEE 830**, **IEEE 829**, and **UML 2.5**). Furthermore, the architecture must guarantee data privacy by employing AES field-level cryptography for all PII stored within the internal SQLite databases.

### 1.6 Problem Complexity
Developing a hybrid IDPS like ROKY introduces significant engineering and data science complexities. 

*   **Massive Data Ingestion & Memory Management:** The system must process high volumes of network traffic data in near real-time. Training ML models on massive academic datasets like **CIC-IDS2018** requires managing tens of millions of rows of flow data. Reading this entirely into memory (RAM) is impossible on standard enterprise hardware. Therefore, the system must utilize techniques like generator-based chunking, reservoir sampling, and strict garbage collection to prevent memory exhaustion (Out-Of-Memory errors) during both the training phase and live CSV ingestion.
*   **High-Dimensional Feature Spaces:** Raw network flows contain hundreds of potential features. Optimizing feature extraction without losing critical threat indicators requires advanced statistical methods. ROKY relies on **Mutual Information** algorithms to aggressively prune the feature space down to the 78 most impactful numeric columns, ensuring the models infer verdicts in milliseconds.
*   **Severe Class Imbalances:** Cyberattack datasets are inherently skewed; 95% of traffic is typically benign, while critical attacks (like specific Web Exploits or Infiltration) represent less than 1% of the data. Training the Stage 2 and Stage 3 classifiers requires complex balancing techniques (such as SMOTE or class-weight penalization) to ensure the models do not simply default to predicting the majority class.
*   **Asynchronous Processing & UI Responsiveness:** Furthermore, maintaining high UI responsiveness on the Glassmorphic dashboard during heavy background data ingestion requires complex multi-threading architectures. The system must asynchronously parse PCAP/CSV files, run concurrent IPS state-tracking checks, execute heavy ML inferences, and commit results to the SQLite database. To prevent database locking, the architecture utilizes strategic index creation, Write-Ahead Logging (WAL) modes, and connection pooling.

### 1.7 Constraints
*   **Time Constraints:** The ML pipeline must infer verdicts in milliseconds to prevent network bottlenecking.
*   **Budget Constraints:** Built utilizing open-source libraries and frameworks to eliminate licensing costs.
*   **Hardware Constraints:** The system must be capable of running efficiently on standard enterprise hardware without requiring dedicated, high-end GPU clusters for basic inference.
*   **Software Constraints:** Must integrate seamlessly with Python 3.10+, Flask, SQLite/SQLAlchemy, and Scikit-Learn.

### 1.8 Standards
ROKY strictly adheres to the following industry standards:
*   **IEEE 830:** Used to formalize the Software Requirements Specification (SRS), ensuring all functional and non-functional requirements are clearly documented.
*   **IEEE 829:** Governs the software testing documentation, defining test plans, test cases, and pass/fail criteria.
*   **UML 2.5:** Defines the correct symbols and shapes for drawing the system's flowcharts, context diagrams, and architectural diagrams.
*   **MITRE ATT&CK:** Serves as the global dictionary for cyber threats, used to correctly name, categorize, and map detected attacks (e.g., "T1498 - Network Denial of Service").

### 1.9 Feasibility Study and Business Canvas
*   **Technical Feasibility:** The system is built upon well-established concepts in data science and cybersecurity. The use of Random Forest algorithms guarantees fast inference, while the integration of established signature engines provides a reliable fallback. The use of Mutual Information feature selection ensures computational efficiency.
*   **Business Canvas (Conceptual):**
    *   *Value Proposition:* AI-driven, hybrid IDPS with low false positives and automated contextual threat intelligence.
    *   *Customer Segments:* Mid-to-large enterprises, SOCs (Security Operations Centers).
    *   *Key Activities:* Continuous ML model training, Snort/ET signature updates, AI integrations.

### 1.10 Thesis Organization
*   **Chapter 1:** Introduction and problem definition.
*   **Chapter 2:** Background, theoretical framework, and market analysis.
*   **Chapter 4:** System Analysis and Requirements (IEEE 830).
*   **Chapter 5:** System Design and Architecture (UML 2.5).
*   **Chapter 6:** Implementation details and technologies.
*   **Chapter 7:** Software Testing (IEEE 829).
*   **Chapter 8:** Conclusion and Future Work.

---

## Chapter 2 - Background and Similar Systems

### 2.1 Background and Theoretical Framework
#### 2.1.1 Introduction
This section explores the foundational theories of network security and the application of machine learning in threat detection.

#### 2.1.2 Overview of Cybersecurity Principles
Cybersecurity relies on the CIA triad: Confidentiality, Integrity, and Availability. An IDPS actively monitors network traffic to prevent unauthorized access (Confidentiality), tampering (Integrity), or DDoS attacks (Availability).

#### 2.1.3 Artificial Intelligence and Machine Learning Framework
Machine learning allows systems to learn from historical data. In ROKY, supervised learning models are trained on labeled datasets containing both benign and malicious network flows to identify complex attack patterns without relying on hardcoded rules.

#### 2.1.4 Intrusion Detection Methodologies
*   **Signature-Based (Misuse):** Compares traffic against a database of known threat signatures. Fast but blind to zero-days.
*   **Anomaly-Based:** Establishes a baseline of normal activity and flags deviations. Can catch zero-days but prone to false positives.

#### 2.1.5 Hierarchical Classification Model
Instead of a single, massive multi-class model, ROKY uses a hierarchy. Stage 1 asks "Is this normal or bad?". If bad, Stage 2 asks "What category of bad?" (e.g., DoS, Web Attack). If necessary, Stage 3 asks "What specific attack?" (e.g., Slowloris, SQLi).

#### 2.1.6 Machine Learning Development Pipeline
The ML pipeline involves data ingestion, cleaning, feature selection (using Mutual Information to pick key features like `Flow_Duration` and `Fwd_Pkt_Len_Max`), model training (Random Forest), hyperparameter tuning, and deployment for real-time inference.

### 2.2 Similar Systems and Market Analysis
#### 2.2.1 Introduction to Market Landscape
The IDPS market is dominated by legacy players focusing heavily on signature-based detection, with ML often bolted on as an afterthought.

#### 2.2.2 Top 10 Market Solutions
1. Cisco Secure IPS (Firepower)
2. Palo Alto Networks Threat Prevention
3. Snort (Open Source)
4. Suricata (Open Source)
5. Fortinet FortiGate IPS
6. Check Point Quantum IPS
7. Trend Micro TippingPoint
8. Zeek (formerly Bro)
9. Trellix IPS
10. Darktrace (AI-focused)

#### 2.2.3 Comparative Analysis: Top 10 Solutions vs. ROKY
| Feature | Legacy Systems (Snort/Cisco) | AI-Only Systems (Darktrace) | ROKY |
| :--- | :--- | :--- | :--- |
| **Detection Engine** | Primarily Signatures | Unsupervised Anomaly | **Hybrid:** Signatures + 3-Stage ML |
| **Threat Context** | Raw Logs | Proprietary AI insights | **Gemini AI + MITRE ATT&CK** |
| **Speed/Resource Usage**| High (if unoptimized) | Very High | **Low (Hierarchical filtering)** |
| **Customizability** | High | Low (Black box) | **High (Transparent UI)** |

---

## Chapter 4 - Analysis

### 4.1 Introduction
This chapter outlines the system architecture and formally specifies the requirements of the ROKY system in accordance with the **IEEE 830** standard for Software Requirements Specification (SRS).

### 4.2 Architectural Analysis & Workflow
The system operates by capturing network flows, preprocessing them to match the CIC-IDS2018 feature set, and passing them through the ML pipeline. Simultaneously, raw packets are evaluated by the IPS engine for TCP state anomalies (SPI), rate limit violations, and signature matches (DPI). Results are aggregated, mapped to MITRE ATT&CK, securely logged in the AES-encrypted database, and displayed on the dark glassmorphic dashboard.

### 4.4 Functional Requirements (IEEE 830)
All requirements follow IEEE terminology:
*   **SHALL** → Mandatory
*   **MUST** → Critical constraint
*   **SHOULD** → Recommended

#### 4.4.1 Threat Detection Engine (IDS/IPS)
**FR-01: Passive Traffic Monitoring**
The system SHALL provide a "Passive (IDS)" operational mode that monitors traffic and generates alerts without dropping or modifying packets.
*   **Priority:** High
*   **Justification:** Allows administrators to monitor network security without risking disruption to legitimate business traffic.

**FR-02: Active Threat Mitigation**
The system SHALL provide an "Active (IPS)" operational mode to dynamically drop packets and shun IP addresses upon detecting malicious activity.
*   **Priority:** High
*   **Justification:** Essential for preventing damage during live cyberattacks.

**FR-03: 3-Stage ML Pipeline Classification**
The system MUST pass network flows through a hierarchical 3-stage ML pipeline (Gatekeeper, Analyst, Specialist) for rapid classification.
*   **Priority:** High
*   **Justification:** Ensures optimal balance between deep detection accuracy and processing speed.

**FR-04: Deep and Stateful Packet Inspection**
The system SHALL analyze packet payloads for signature matches (DPI) and track TCP session states (SPI) for protocol anomalies.
*   **Priority:** High
*   **Justification:** Necessary to catch attacks that flow-analysis might miss, such as specific web exploits.

#### 4.4.2 User Authentication and Security
**FR-05: Account Lockout Mechanism**
The system MUST lock an account for exactly 5 minutes after 3 consecutive failed login attempts.
*   **Priority:** High
*   **Justification:** Protects the dashboard from brute-force password attacks.

**FR-06: OTP Authentication**
The system SHOULD support One-Time Passwords (OTP) for enhanced login security.
*   **Priority:** Medium
*   **Justification:** Adds an additional layer of security beyond standard passwords.

#### 4.4.3 Alerting and Reporting
**FR-07: Contextual Watchdog Alerts**
The system SHALL dispatch SMTP email alerts containing contextual threat data mapped to the MITRE ATT&CK framework.
*   **Priority:** High
*   **Justification:** Ensures administrators receive actionable intelligence immediately.

**FR-08: Alert Suppression**
The system MUST suppress duplicate email alerts for the same threat vector within a specific timeframe.
*   **Priority:** High
*   **Justification:** Prevents alert fatigue and protects the SMTP server from rate-limiting/blacklisting.

#### 4.4.4 Artificial Intelligence Integration
**FR-09: Natural Language Threat Explanation**
The system SHALL integrate with Gemini 2.5 Flash to provide plain-English explanations of detected network threats.
*   **Priority:** Medium
*   **Justification:** Reduces the cognitive load on security analysts by explaining raw log data.

### 4.5 Non-Functional Requirements (IEEE 830)

#### 4.5.1 Performance & Speed
**NFR-01: High Speed Processing**
The system SHALL process all network traffic fast enough so that users do not notice a slowdown.
*   **Verification:** Measure the network speed with and without the system running.

**NFR-02: Fast Dashboard Loading**
The system MUST load the main dashboard page in under 2 seconds.
*   **Verification:** Reload the page in a browser and time how long it takes to fully display.

**NFR-03: Quick Mode Switching**
The system SHALL switch between Passive, Active, and Hybrid modes instantly.
*   **Verification:** Click the mode buttons in the UI and verify the visual change happens immediately.

**NFR-04: Machine Learning Latency**
The Stage 1 Gatekeeper model MUST render a classification verdict in under 5 milliseconds per flow.
*   **Verification:** Use benchmarking scripts to time the `predict()` function over 100,000 flows.

#### 4.5.2 Scalability & Resource Management
**NFR-05: Memory Safe Ingestion**
The system SHALL ingest massive CSV files (up to 100,000 rows) without exhausting system RAM.
*   **Verification:** Monitor RAM usage during large CSV uploads to ensure it remains below the system threshold.

#### 4.5.3 Security
**NFR-06: Secure Password Storage**
The system MUST hash all user passwords utilizing Werkzeug security protocols (PBKDF2); passwords MUST NEVER be stored in plain text.
*   **Verification:** Inspect the database directly using an SQLite viewer to confirm passwords are unrecognizable hashes.

**NFR-07: AES Encrypted PII**
The system MUST encrypt sensitive fields, such as Source and Destination IP addresses, at rest within the database.
*   **Verification:** Inspect the database file offline to verify IPs are stored as encrypted blobs, not plain strings.

#### 4.5.4 Usability
**NFR-08: Glassmorphic Aesthetics**
The system SHOULD employ a modern, dark glassmorphic design palette to reduce eye strain.
*   **Verification:** Perform a visual review against the UI specifications to ensure deep greens (`#091413`) and cyan accents (`#B0E4CC`) are present.

---

## Chapter 5 - Design

### 5.1 Introduction
This chapter details the architectural decisions and visualizes the system using **UML 2.5** standards. The design phase was highly iterative, ensuring the final architecture met both speed and accuracy requirements.

### 5.2 Design Alternatives (Iterative Design)
#### 5.2.1 Preliminary Design (Iteration 1): Single-Stage Deep Learning
The initial design utilized a massive Deep Neural Network (DNN) to classify all 15 attack types simultaneously. *Result:* Rejected due to excessive inference latency and high hardware requirements.

#### 5.2.2 Intermediate Design (Iteration 2): Two-Stage Binary-to-Multiclass
The second iteration used a binary classifier (Normal vs. Attack), followed by a massive multiclass model. *Result:* Faster, but accuracy dropped on minority classes (like rare Web Attacks) because they were overshadowed by large volume attacks (like DDoS).

#### 5.2.3 Final Design (The Solution): 3-Stage Brain with Hybrid IPS Muscle
The final implemented architecture in ROKY consists of:
1.  **Stage 1: The Gatekeeper:** Binary Random Forest (Fast filter).
2.  **Stage 2: The Analyst:** Five dedicated Category Classifiers (DoS, Botnet, Web, Brute Force, Infiltration). Includes a fallback multiclass model.
3.  **Stage 3: The Specialist:** Specific Attack Classifiers (e.g., differentiating Slowloris from Hulk).
*Additionally*, this ML "Brain" is paired with an IPS "Muscle" engine handling SPI and deep signature parsing.

#### Why this is the chosen design
This hierarchical structure ensures that the majority of traffic (which is normal) only consumes the computation required for a single binary check. Only deeply suspicious traffic triggers the heavier Stage 2 and Stage 3 models, maximizing overall system throughput without losing granularity on malicious traffic.

### 5.3 Database Architecture and Cryptography
ROKY utilizes **SQLAlchemy** mapped to a local SQLite instance (`instance/hades_secure.db`). The database is heavily optimized for fast read/writes during packet ingestion and employs field-level cryptography for Personally Identifiable Information (PII).
*   **Hashing Engine:** `werkzeug.security` is used to hash all administrative passwords (`generate_password_hash` / PBKDF2).
*   **Field-Level AES Encryption:** ROKY utilizes `sqlalchemy_utils.EncryptedType` paired with an `AesEngine` (PKCS5 padding). The master encryption key is pulled from the environment (`Config.DB_ENCRYPTION_KEY`). This ensures that even if the raw SQLite `.db` file is exfiltrated, sensitive data cannot be read.

The architecture comprises 8 core tables, including `users`, `attack_logs`, `alert_configs` (tracking over 40 distinct system toggles), `blocked_ips`, and `signatures` (housing Snort and ET Open rules).

### 5.4 Technologies and Tools Used
*   **Backend:** Python 3.10+, Flask
*   **Database:** SQLite / SQLAlchemy (with `sqlalchemy-utils` encrypted columns)
*   **Machine Learning:** Scikit-Learn, Pandas, NumPy
*   **Frontend:** HTML5, Vanilla CSS (Glassmorphism UI), JavaScript
*   **AI Integration:** Google Gemini SDK (Gemini 2.5 Flash)
*   **Diagramming:** Mermaid.js (UML 2.5 compliant, visually rendered in HTML)

---

## Chapter 6 - Implementation

### 6.1 Introduction
This chapter covers the practical execution of the design, detailing the environments, data pipelines, and core algorithms implemented to build ROKY.

### 6.2 Data Engineering Pipeline
#### 6.2.1 Data Cleaning and Pre-processing
Raw network datasets are notoriously messy. ROKY's pipeline strictly normalizes columns (stripping leading/trailing spaces, replacing spaces with underscores) and injects missing CIC-IDS2018 columns (up to 78 numeric features) automatically via vectorized Pandas operations to prevent Python loop bottlenecks.

#### 6.2.2 Mutual Information Feature Selection
Instead of processing all 78+ network features, ROKY uses Mutual Information to select the most statistically significant features for threat detection (e.g., `Flow_Duration`, `Tot_Fwd_Pkts`, `Fwd_Pkt_Len_Max`), radically reducing computation time while maintaining accuracy.

### 6.3 The 3-Stage ML Pipeline Implementation
#### 6.3.1 Stage 1: The Gatekeeper (Binary Classification)
A highly optimized Binary Classifier (`models/ml/stage1_binary.py`) trained to aggressively flag anything resembling an anomaly. Normal traffic is passed immediately, minimizing latency.

#### 6.3.2 Stage 2: The Analyst (Macroscopic Categorization)
Traffic flagged by Stage 1 enters Stage 2 (`models/ml/stage2_category.py`). Here, scikit-learn ML components categorize the anomaly into broad threat families: `DOS+DDOS`, `BOTNET`, `BRUTE_FORCE`, `WEB_ATTACKS`, or `INFILTRATION`. 

#### 6.3.3 Stage 3: The Specialist (Specific Attack Fingerprinting)
Once categorized, traffic moves to sub-models (`models/ml/stage3_specific.py`). These identify the precise attack vector or tool being used, identifying specific attacks such as `FTP-BruteForce`, `SSH-BruteForce`, `DoS attacks-Hulk`, `DoS attacks-GoldenEye`, `Bot`, or `DDoS attacks-LOIC-HTTP`.

### 6.4 The Active Enforcement Engine (IPS)
The ML "Brain" is backed by an IPS "Muscle" engine. This active mitigation layer inspects traffic using Deterministic Threat Dictionaries, utilizing Snort and EmergingThreats (ET) Open rules. The engine evaluates inbound packets against regex and PCRE patterns in real-time, executing dynamic IP shunning (`blocked_ips` table) and TCP state checking to severe connections instantaneously.

### 6.5 Generative AI Integration (ROKY Cyber Assistant)
ROKY is not just an algorithm; it is a conversational assistant powered by Google's Gemini 2.5 Flash model (`utils/chatbot.py`).
*   **Contextual Awareness:** The AI is fed the current system state, recent logs, active IPS mode, and detected signatures.
*   **Automated Summaries:** When a critical event occurs, ROKY can proactively generate a natural language summary of the threat and recommend mitigation steps.
*   **In-App Chat:** Users can chat directly with ROKY in the dashboard to ask questions about specific IPs, request firewall rule generation, or ask for explanations of specific attack types.

### 6.6 User Interface and Dashboards
The frontend (`routes/dashboard.py`, `templates/`) is built using Jinja2 templates and pure Vanilla CSS featuring a highly polished "Dark Glassmorphism" aesthetic. The palette utilizes deep greens (`--bg-primary: #050e0c`) and cyan accents (`--cyan: #B0E4CC`).
*   **Admin Dashboard:** The central SOC overview showing live traffic velocity and block rates.
*   **Live Monitor:** A real-time scrolling terminal view of incoming network flows.
*   **Hybrid Dashboard:** Visualizes the intersection of deterministic Signature matches and ML anomaly detections.
*   **Proactive UI Bubbles:** Configurable settings allow the ROKY cyber-dog avatar to pop up within the dashboard UI to alert users to specific events, such as unauthorized root elevations.

### 6.7 Adherence to Professional Standards
All code follows PEP-8 style guidelines where practical. The architecture respects MVC (Model-View-Controller) principles, strongly separating database models (`models/database.py`), routing logic (`routes/`), utility engines (`utils/ips_engine.py`), and frontend presentation (`templates/`).

---

## Chapter 7 - Testing

### 7.1 Software Test Plan (IEEE 829)
Testing was conducted rigorously following the **IEEE 829 Standard for Software Test Documentation**. The goal was to verify that the software meets both functional requirements (accuracy, correctness) and non-functional requirements (speed, UI responsiveness).

#### 7.1.1 Features to be Tested
1.  **Authentication & Lockout:** Verify 5-minute lockout on 3 failed attempts, and verify strike resets.
2.  **ML Inference Accuracy:** Verify anomaly detection against known malicious datasets across all 3 stages.
3.  **IPS State Tracking & Rate Limiting:** Verify detection of invalid TCP flag combinations and sliding-window rate limit triggers.
4.  **SMTP Watchdog Alerts:** Verify email dispatch logic, custom HTML generation, and duplicate alert suppression.

#### 7.1.2 Testing Approach & Scenarios
| Test Case ID | Description | Input / Action | Expected Result | Pass/Fail Criteria |
| :--- | :--- | :--- | :--- | :--- |
| **TC-01** | Brute Force Lockout | 3 incorrect password entries | Account locked for 5 min | **PASS** if lockout activates, and strikes reset back to 0 after 5 min. |
| **TC-02** | Binary Detection | Upload CSV with known SYN flood | Stage 1 flags as Anomaly | **PASS** if False Negative rate < 1%. |
| **TC-03** | MITRE Mapping | Process DoS attack log | Dashboard displays T1498 | **PASS** if correct MITRE ID is assigned. |
| **TC-04** | IPS Rate Limit | Simulate >20 pkts/sec from 1 IP | IP added to Blocked list | **PASS** if IP is dynamically shunned via `RateLimiter`. |
| **TC-05** | Email Suppression | Trigger 10 identical alerts | 1 Email sent, 9 cached | **PASS** if SMTP server is not spammed by duplicate alert triggers. |

#### 7.1.3 Pass/Fail Criteria
A module passes if it meets the functional requirement without raising unhandled server exceptions (HTTP 500) and executes within the predefined performance boundaries (NFRs).

---

## Chapter 8 - Conclusion and Future Work

### 8.1 Conclusion
The ROKY project successfully demonstrates that the traditional compromise between security accuracy and network throughput can be overcome. By implementing a hierarchical, 3-Stage Machine Learning pipeline backed by a traditional IPS engine handling DPI and SPI, the system effectively filters benign traffic while executing deep, context-aware analysis on actual threats. The strict adherence to **IEEE 830**, **IEEE 829**, and **UML 2.5** ensured a disciplined development process, resulting in a highly stable product. Furthermore, the integration of **MITRE ATT&CK** categorizations and Generative AI (Gemini 2.5 Flash) transforms raw network data into actionable, human-readable intelligence, vastly improving the efficiency of Security Operations Centers (SOCs).

### 8.2 Future Work
While the current prototype is highly capable, several avenues exist for future enhancement. Firstly, migrating the data ingestion pipeline from CSV-based flow analysis to direct, real-time packet capture (via libraries like `libpcap` or `scapy`) would allow ROKY to operate seamlessly in an inline network topology. Secondly, the Machine Learning models could be upgraded to utilize continuous online learning, allowing the system to adapt to new zero-day threats autonomously without requiring manual retraining phases. Finally, expanding the AI integration to support automated response playbook generation (SOAR capabilities) would further reduce the manual workload on human analysts.

---

## References
1.  IEEE Computer Society. (1998). *IEEE Recommended Practice for Software Requirements Specifications (IEEE Std 830-1998).*
2.  IEEE Computer Society. (2008). *IEEE Standard for Software and System Test Documentation (IEEE Std 829-2008).*
3.  Object Management Group (OMG). (2015). *Unified Modeling Language (UML) Specification, Version 2.5.*
4.  The MITRE Corporation. *MITRE ATT&CK Framework.* Retrieved from https://attack.mitre.org/
5.  Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization.* 4th International Conference on Information Systems Security and Privacy (ICISSP).

---

## Appendix A - Senior Project Summary Report
**Project Title:** ROKY
**Project Type:** Cybersecurity / Machine Learning / Software Engineering
**Primary Focus:** Developing a Hybrid Intrusion Detection and Prevention System.

**Project Summary:**
ROKY is an advanced security platform designed to protect networks from sophisticated cyber threats by merging rules-based inspection with machine learning. The core innovation of the project is its 3-Stage Hierarchical ML Pipeline (trained on CIC-IDS2018), which dynamically allocates computational resources based on threat severity, ensuring ultra-fast processing speeds without sacrificing detection accuracy. The system provides active mitigation (IPS) capabilities, including dynamic rate limiting and stateful packet inspection against Snort/ET signatures. To aid security analysts, ROKY maps all detected anomalies to the MITRE ATT&CK framework and utilizes Google's Gemini 2.5 Flash AI to act as an interactive Cyber Assistant, capable of generating plain-English explanations of complex network attacks. The project features a custom-built dark glassmorphic UI, a highly secure AES-encrypted database architecture, and was meticulously documented and tested according to rigorous IEEE software engineering standards.
