# ForenSight User Guide

## 1. Introduction

This guide explains how to use the ForenSight application.

ForenSight is a digital forensics and incident investigation platform. It provides features for evidence management, memory analysis, Windows event log analysis, network analysis, threat detection, IOC management, case management, timeline review, and forensic report generation.

## 2. Starting the Application

Open PowerShell and navigate to the ForenSight project directory.

Activate the virtual environment:

```powershell
.\venv\Scripts\Activate.ps1
```

Make sure the required environment variables are configured.

Start the application:

```powershell
python run.py
```

Open the application in your browser:

```text
http://127.0.0.1:5001
```

## 3. Logging In

Open the application login page.

Enter your registered username and password.

After successful authentication, you can access the application features allowed for your account.

New users must submit a registration request. An administrator must approve the request before an investigator account is created.

## 4. User Roles

ForenSight supports three user roles.

### ADMIN

Administrators have broad access to application features.

They can manage investigation cases, review account requests, manage case members, and perform authorized forensic activities.

### INVESTIGATOR

Investigators can perform authorized forensic analysis and work with cases assigned to them.

Their access is restricted according to case membership and evidence permissions.

### AUDITOR

Auditors can review authorized investigation information and records.

Their access is limited according to role permissions and case membership. They have read-only permissions for supported IOC management operations.

## 5. Evidence Management

The evidence management feature allows authorized users to upload and review digital evidence.

### Uploading Evidence

1. Open the Evidence section.
2. Select an evidence file.
3. Provide the required information.
4. Select an investigation case when applicable.
5. Submit the upload.
6. Review the evidence record.

The application calculates a SHA-256 hash when evidence is registered.

### Verifying Evidence

1. Open the evidence record.
2. Select the verification option.
3. Review the verification result.

Possible results include:

- VERIFIED: The current file matches its registered hash.
- COMPROMISED: The current file does not match its registered hash.
- MISSING: The evidence file cannot be found.

Verification results help investigators identify changes to registered evidence.

## 6. Memory Forensics

The memory forensics feature uses Volatility 3 to analyze memory dump files.

### Running Memory Analysis

1. Open the Memory section.
2. Select the required evidence.
3. Choose an available analysis plugin.
4. Start the analysis.
5. Wait for the analysis to finish.
6. Review the stored results.

Available plugins include:

- Info
- PsList
- PsTree
- PsScan
- NetScan
- DllList
- Malfind

The Volatility 3 command-line tool must be available for memory analysis.

## 7. Windows Event Log Analysis

This feature examines Windows Event Log files with the EVTX extension.

### Running Event Log Analysis

1. Open the Event Logs section.
2. Select the required EVTX evidence.
3. Start the analysis.
4. Review the analysis results.

The application identifies selected event categories:

- Successful logons
- Failed logons
- Process creation events

These records can help investigators understand selected Windows activities.

## 8. Network Forensics

The network forensics feature analyzes PCAP and PCAPNG files using Scapy.

### Running Network Analysis

1. Open the Network section.
2. Select the required network evidence.
3. Start the analysis.
4. Review the results.

The analysis can display:

- IPv4 and IPv6 traffic information.
- TCP and UDP packet counts.
- Source and destination IP addresses.
- Destination ports.
- Network connections.
- DNS queries.
- Selected suspicious network findings.

Suspicious findings should be reviewed before drawing conclusions.

## 9. Threat Detection

The threat detection module reviews supported forensic analysis results.

### Reviewing Detections

1. Open the Threat Detection section.
2. Review the available findings.
3. Check the severity and related evidence.
4. Review the detection details.
5. Update the detection status when required.

The application checks selected memory, event log, and network findings.

The repeated failed logon rule uses a threshold of five failed logons in a completed event log analysis.

Detection results are investigative leads, not automatic proof of compromise.

## 10. Case Management

Case management helps organize investigation activities.

### Creating a Case

1. Open the Cases section.
2. Select the option to create a case.
3. Enter the case title.
4. Add a description.
5. Select the priority.
6. Submit the case.

### Managing a Case

Authorized users can:

- Review case details.
- Update case information.
- Change case priority.
- Update case status.
- Link evidence to a case.
- Review case activity.

Administrators can also manage case membership.

## 11. IOC Management

The IOC Management module allows authorized users to manually register and manage indicators of compromise.

Supported indicator types include:

- IP addresses
- Domains
- URLs
- MD5 hashes
- SHA-1 hashes
- SHA-256 hashes
- SHA-512 hashes

### Registering an IOC

1. Open the IOC Management section.
2. Select the investigation case.
3. Choose the indicator type.
4. Enter the indicator value.
5. Provide the available severity and confidence information.
6. Add the source and investigation notes when required.
7. Submit the indicator.
8. Review the saved IOC record.

The application normalizes supported indicator values and prevents duplicate indicators within the same case, type, and normalized value.

### Reviewing and Filtering IOCs

Users with appropriate case permissions can review IOC records.

Available management features include:

- Searching and filtering indicators.
- Filtering by indicator type.
- Filtering by severity.
- Filtering by status.
- Reviewing indicator details.
- Exporting IOC records to CSV.

### Updating IOC Status

Available IOC statuses include:

- NEW
- INVESTIGATING
- CONFIRMED_MALICIOUS
- BENIGN
- RESOLVED

Authorized users can update supported indicator fields and investigation status.

Auditors have read-only access to supported IOC operations.

IOC registration is manual. The module does not automatically extract indicators from forensic artifacts or independently determine whether an indicator is malicious. Analysts must validate indicators using supporting evidence and appropriate threat intelligence.

## 12. Timeline Analysis

The timeline feature brings together important activities recorded by different application modules.

### Viewing the Timeline

1. Open the Timeline section.
2. Review the displayed events.
3. Use the available filters.
4. Select an evidence record or event type when needed.
5. Review events in chronological order.

The timeline can include evidence uploads, integrity verification, forensic analysis activities, audit records, and threat detections.

## 13. Forensic Reports

ForenSight supports PDF report generation.

Available report types include:

- CASE_SUMMARY
- EVIDENCE_SUMMARY
- FULL_FORENSIC

### Generating a Report

1. Open the Reports section.
2. Select the required report type.
3. Provide the required investigation information.
4. Submit the report request.
5. Review the generated report.

### Verifying a Report

The application calculates a SHA-256 hash for generated PDF reports.

Use the report verification feature to check whether the current PDF matches its stored hash.

## 14. Audit Records

Audit records help investigators review important activities.

Depending on the user's permissions, records can include:

- Evidence uploads.
- Evidence verification.
- Forensic analysis activities.
- Threat detection activity.
- Case activity.
- Supported IOC management activities.

These records support investigation review and accountability.

## 15. Logging Out

Use the application's logout option when you finish your work.

The logout operation uses a POST request and requires the appropriate CSRF protection.

## 16. Important Usage Notes

- Upload only evidence files that you are authorized to examine.
- Verify evidence integrity before forensic analysis.
- Keep original evidence files protected.
- Review forensic results carefully.
- Treat suspicious findings as indicators that require further investigation.
- Protect administrator credentials.
- Do not share investigation data with unauthorized users.
- Keep database and evidence backups secure.

## 17. Conclusion

ForenSight provides a single application for managing digital evidence and performing selected forensic investigation activities.

Following this guide helps users understand the main application features and use them in an organized investigation workflow.