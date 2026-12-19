# ForenSight

## Digital Forensics and Incident Investigation

## 1. About the Project

ForenSight is a digital forensics and incident investigation platform developed using Python and Flask.

I built this project to make it easier to examine digital evidence and understand what happened during a security incident.

The application brings different forensic activities together in one place. Users can upload evidence, check file integrity, analyze memory dumps, examine Windows event logs, investigate network traffic, review suspicious activity, and manage indicators of compromise.

It also provides investigation case management, timeline analysis, audit records, and PDF forensic report generation.

## 2. What Can ForenSight Do?

### 2.1 Evidence Management

- Upload digital evidence files.
- Calculate SHA-256 hashes when evidence is registered.
- Check whether an evidence file has changed.
- View file details and verification history.
- Connect evidence files to investigation cases.

### 2.2 Memory Forensics

- Analyze memory dump files using Volatility 3.
- Check running processes.
- View parent and child process relationships.
- Examine network-related memory artifacts.
- Look for suspicious memory regions using the Malfind plugin.

### 2.3 Windows Event Log Analysis

- Read Windows Event Log files with the EVTX extension.
- Find successful login events.
- Identify failed login attempts.
- Examine process creation events.
- Review event counts and analysis results.

### 2.4 Network Forensics

- Analyze PCAP and PCAPNG files.
- Examine TCP and UDP traffic.
- Identify source and destination IP addresses.
- Review ports and network connections.
- Check DNS queries.
- Highlight network activity that may need further investigation.

### 2.5 Threat Detection

- Check results from memory, event log, and network analysis.
- Identify repeated failed login attempts.
- Highlight selected suspicious network and memory activity.
- View findings based on severity.
- Update the status of a detection as the investigation progresses.

### 2.6 IOC Management

- Manually register indicators of compromise.
- Support IP addresses, domains, URLs, and MD5, SHA-1, SHA-256, and SHA-512 hashes.
- Normalize supported indicator values.
- Prevent duplicate indicators within the same case and indicator type.
- Search and filter indicators by type, severity, and status.
- Update supported indicator details and investigation status.
- Export IOC records to CSV.
- Apply role-based permissions and case-level access restrictions.

IOC registration is manual. The module does not automatically extract indicators from forensic artifacts or independently determine whether an indicator is malicious.

### 2.7 Case Management

- Create investigation cases.
- Add evidence to cases.
- Set case priority and status.
- Manage investigator access.
- Maintain a record of case activities.

### 2.8 Timeline Analysis

- Bring together events from different forensic modules.
- View events in chronological order.
- Filter events by evidence and event type.
- Follow the sequence of activities recorded during an investigation.

### 2.9 Forensic Reports

- Generate PDF reports.
- Create case summary reports.
- Create evidence summary reports.
- Generate full forensic reports.
- Include available analysis results and evidence details.
- Check report integrity using SHA-256 hashes.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Flask | Web application and APIs |
| SQLite | Store application records |
| HTML, CSS, JavaScript | User interface |
| Flask-Login | User login and session management |
| Argon2 | Password hashing |
| Flask-WTF | CSRF protection |
| Volatility 3 | Memory analysis |
| Scapy | Network packet analysis |
| python-evtx | Windows Event Log parsing |
| ReportLab | PDF report generation |
| unittest | Application testing |

## 4. Project Structure

```text
ForenSight/
|
|-- run.py
|-- database.py
|-- auth.py
|-- authorization.py
|-- evidence_manager.py
|-- create_admin.py
|-- requirements.txt
|
|-- case_management/
|-- event_log_analysis/
|-- forensic_reports/
|-- ioc/
|-- memory_forensics/
|-- network_forensics/
|-- threat_detection/
|-- timeline_analysis/
|
|-- migrations/
|-- tests/
|-- templates/
|-- static/
|
|-- docs/
|   |-- ARCHITECTURE.md
|   |-- INSTALLATION.md
|   |-- SECURITY.md
|   |-- TESTING.md
|   |-- USER_GUIDE.md
|
|-- evidence_storage/
|-- generated_reports/
|-- instance/
|-- backups/
```

The evidence files, database, generated reports, and backups are stored locally. They should be protected and excluded from normal Git tracking.

## 5. Installation and Setup

### Step 1: Clone the Repository

Open PowerShell and run:

```powershell
git clone YOUR_REPOSITORY_URL
cd ForenSight
```

Replace `YOUR_REPOSITORY_URL` with your actual GitHub repository URL.

### Step 2: Create a Python Environment

```powershell
py -3.11 -m venv venv
```

### Step 3: Activate the Environment

```powershell
.\venv\Scripts\Activate.ps1
```

### Step 4: Install the Required Packages

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Step 5: Configure Environment Variables

ForenSight reads configuration from operating-system environment variables. A `.env` file is not automatically loaded by the application.

For local development, configure the variables in PowerShell:

```powershell
$env:FORENSIGHT_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"
$env:FORENSIGHT_HTTPS = "false"
```

The secret key should be kept private. These PowerShell variables remain available only in the current session unless configured persistently.

### Step 6: Initialize a New Database

The following commands are for a fresh installation with a new database only.

```powershell
python database.py
python -m ioc.init_db
```

### Step 7: Create the First Administrator

For a fresh installation, create the initial administrator account:

```powershell
python create_admin.py
```

Follow the prompts to provide the administrator username, email, and password.

Do not run database initialization or administrator creation commands against an existing installation as routine maintenance. Preserve existing database records and user accounts.

### Step 8: Configure Volatility 3

Make sure the Volatility 3 command-line tool is installed and available in the system PATH.

Check availability using:

```powershell
Get-Command vol
vol -h
```

Memory analysis requires the Volatility command-line tool to be accessible.

### Step 9: Start the Application

```powershell
python run.py
```

Open the following address in your browser:

```text
http://127.0.0.1:5001
```

## 6. Running the Tests

To run the complete test suite, use:

```powershell
python -m unittest discover -s tests -t . -v
```

The latest recorded full regression test run completed with:

```text
Ran 119 tests
OK
```

This is the last recorded result, not a guarantee of the current test count or the result of a new test run.

More details are available in `docs/TESTING.md`.

## 7. Project Documentation

The `docs` folder contains additional information about the project.

- `ARCHITECTURE.md` explains how the application is organized.
- `INSTALLATION.md` explains how to install and run the project.
- `SECURITY.md` describes the security features and limitations.
- `TESTING.md` explains the test suite and test execution.
- `USER_GUIDE.md` explains how to use the application.

## 8. Security Notes

ForenSight includes authentication, role-based access control, password hashing, CSRF protection, evidence integrity checks, case-level access restrictions, and audit records.

There are also some limitations to keep in mind:

- A matching SHA-256 hash shows that the checked file matches its registered hash. It does not prove that the original file was never modified before registration.
- Read-only file protection is an application-level safeguard. It does not make a file impossible to change.
- Threat detection results are investigative leads. They do not automatically prove that an attack occurred.
- IOC records are manually registered and require analyst validation. They are not automatic malware verdicts.
- Report verification checks the PDF against the hash stored in the database. The database hash itself must also be protected.
- Investigation results should be reviewed before making final conclusions.
- The local development server is not a production deployment configuration.

## 9. Why I Built This Project

I developed ForenSight to improve my practical understanding of cybersecurity and digital forensics.

While working on it, I gained experience with Python, Flask, databases, authentication, evidence handling, forensic tools, network analysis, IOC management, and security testing.

My aim was to build a project that brings several important forensic investigation activities into one application instead of handling each activity separately.