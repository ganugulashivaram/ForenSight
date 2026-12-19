# ForenSight Architecture



## 1. Introduction



ForenSight is a digital forensics and incident investigation application developed using Python and Flask.



The application brings different forensic activities together in one place. It allows users to manage digital evidence, perform forensic analysis, review suspicious findings, manage investigation cases, and generate PDF reports.



This document explains the main components of the application and how they work together.



## 2. Application Architecture



ForenSight follows a modular application structure. Each major forensic activity is maintained in a separate module.



The Flask application handles user requests and connects the different modules with the database and forensic tools.



The main application components are:



\- User interface

\- Flask application and API routes

\- Authentication and authorization

\- Forensic analysis modules

\- Threat detection

\- Case and timeline management

\- Report generation

\- SQLite database

\- Local evidence and report storage



## 3. Main Project Components



### 3.1 Application Entry Point



File: run.py



The run.py file is the main entry point of the application.



Its responsibilities include:



\- Creating the Flask application.

\- Loading application configuration.

\- Enabling CSRF protection.

\- Initializing authentication.

\- Registering application routes and blueprints.

\- Applying login protection to application pages and APIs.

\- Starting the local development server.



The application runs locally at http://127.0.0.1:5001.



### 3.2 Authentication



File: auth.py



The authentication module manages user login, registration requests, and account administration.



Main responsibilities include:



\- User login and logout.

\- Password verification using Argon2.

\- Handling registration requests.

\- Managing failed login attempts.

\- Applying temporary account lockout.

\- Allowing administrators to review account requests.

\- Managing user sessions through Flask-Login.



New registration requests require administrator approval before an investigator account is created.



### 3.3 Authorization



File: authorization.py



The authorization module controls access to application features, investigation cases, and evidence.



The application supports three roles:



\- ADMIN

\- INVESTIGATOR

\- AUDITOR



Access is checked based on the user's role and case membership.



Administrators have broader access. Investigators and auditors have access according to their assigned investigation cases and related evidence permissions.



### 3.4 Evidence Management



File: evidence\_manager.py



The evidence management module handles uploaded digital evidence.



Its responsibilities include:



\- Accepting evidence uploads from authorized users.

\- Generating SHA-256 hashes.

\- Recording evidence details in the database.

\- Applying application-level read-only file protection.

\- Verifying evidence integrity.

\- Recording evidence-related audit activities.



Evidence files are stored in the evidence\_storage directory.



### 3.5 Memory Forensics



Directory: memory\_forensics



This module uses Volatility 3 to examine memory dump files.



Approved analysis plugins include:



\- Info

\- PsList

\- PsTree

\- PsScan

\- NetScan

\- DllList

\- Malfind



The analysis manager checks evidence integrity before running an analysis and stores the results in the database.



### 3.6 Windows Event Log Analysis



Directory: event\_log\_analysis



This module reads Windows Event Log files with the EVTX extension.



It extracts event information and identifies selected Windows events.



The current event categories include:



\- Successful logons

\- Failed logons

\- Process creation events



Analysis results are stored in the database for later review.



### 3.7 Network Forensics



Directory: network\_forensics



This module uses Scapy to analyze PCAP and PCAPNG files.



It examines:



\- IPv4 and IPv6 traffic.

\- TCP and UDP packets.

\- Source and destination IP addresses.

\- Destination ports.

\- DNS queries.

\- Network connections.



It also highlights selected suspicious network patterns for further investigation.



### 3.8 Threat Detection



Directory: threat\_detection



The threat detection engine reviews completed forensic analysis results.



It checks selected findings from:



\- Memory analysis

\- Windows Event Log analysis

\- Network analysis



It can identify repeated failed logons, selected suspicious network findings, and selected suspicious memory findings.



New detections are stored in the database with severity and investigation status information.



These findings are intended to support investigation. They do not automatically prove that an attack occurred.



### 3.9 Case Management



Directory: case\_management



The case management module helps users organize forensic investigations.



It supports:



\- Creating investigation cases.

\- Setting case priority and status.

\- Linking evidence to cases.

\- Managing case members.

\- Recording case activities.

\- Controlling access to case information.



### 3.10 Timeline Analysis



Directory: timeline\_analysis



The timeline module brings together important events from different application modules.



It includes evidence uploads, integrity verification, audit activities, forensic analysis activities, and threat detections.



Users can review these events in chronological order.



### 3.11 Forensic Reports



Directory: forensic\_reports



This module generates PDF reports using ReportLab.



Available report types include:



\- Case summary reports

\- Evidence summary reports

\- Full forensic reports



The reports can include evidence information, integrity results, analysis details, detections, and investigation activity.



The generated PDF file is assigned a SHA-256 hash for later integrity verification.




### 3.12 IOC Management

Directory: ioc

The IOC Management module supports manual registration and tracking of indicators of compromise.

It supports:

- Registering IP addresses, domains, URLs and file hashes.
- Normalizing indicator values.
- Preventing duplicate indicators within the same case.
- Filtering and searching indicators.
- Tracking severity, confidence and investigation status.
- Exporting indicator records as CSV.

IOC records are associated with investigation cases and are subject to role-based access and case membership checks.

The module does not automatically extract indicators from forensic evidence or independently determine whether an indicator is malicious.

## 4. Database Architecture



ForenSight uses SQLite to store application records.



Database file:



instance/forensics.db



The database contains records related to:



\- Users

\- Evidence

\- Evidence verification

\- Evidence audit history

\- Memory analyses

\- Event log analyses

\- Network analyses

\- Threat detections

\- Investigation cases

\- Case evidence relationships

\- Case activity

\- Forensic reports

\- IOC indicator records



The database connection and initialization logic are maintained in database.py.



## 5. File Storage



The application stores its files locally.



Main storage directories:



evidence\_storage



Stores uploaded digital evidence.



generated\_reports



Stores generated forensic PDF reports.



instance



Stores the SQLite database.



backups



Stores database backup files created by the migration process.



These directories contain application data and should not be treated as ordinary source-code files.



## 6. Investigation Workflow



A typical investigation workflow follows these steps:



1\. An authorized user logs in.

2\. The user creates or opens an investigation case.

3\. Digital evidence is uploaded.

4\. The application calculates and records the evidence SHA-256 hash.

5\. Evidence integrity is checked before analysis.

6\. The user selects an appropriate forensic analysis module.

7\. Analysis results are stored in the database.

8\. The threat detection engine reviews supported analysis results.

9\. Findings are reviewed and managed by authorized users.

10\. Investigation activities are available through the timeline.

11\. A forensic report can be generated for the investigation.



## 7. Security and Access Control



Security controls are applied across the application.



Important controls include:



\- Password hashing with Argon2.

\- Flask-Login session management.

\- Role-based access control.

\- Case membership checks.

\- CSRF protection.

\- Failed login protection.

\- Evidence integrity verification.

\- Evidence audit records.

\- Restricted forensic plugin execution.



## 8. Technology Stack



Python is used for application logic.



Flask provides the web application and API functionality.



SQLite stores application records.



Volatility 3 supports memory analysis.



Scapy supports network packet analysis.



python-evtx supports Windows Event Log parsing.



ReportLab generates PDF reports.



HTML, CSS, and JavaScript provide the user interface.



## 9. Architecture Limitations



ForenSight is a local development and learning project.



Its evidence file protection is an application-level safeguard and does not guarantee complete file immutability.



Forensic findings are indicators that require investigation and human review.



The application should undergo further security review and testing before being used in a production environment.



## 10. Conclusion



ForenSight combines evidence management, memory analysis, event log analysis, network analysis, threat detection, case management, timeline review, and report generation in one application.



Its modular structure makes it easier to maintain individual components and understand how different forensic activities work together during an investigation.




