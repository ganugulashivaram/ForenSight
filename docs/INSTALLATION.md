# ForenSight Installation Guide

## 1. Introduction

This guide explains how to install and run ForenSight on a Windows computer.

ForenSight is a digital forensics and incident investigation application developed using Python and Flask. It uses SQLite for database storage and forensic tools for analyzing digital evidence.

## 2. System Requirements

The following software and tools are required:

- Windows 10 or Windows 11
- Python 3.11
- Git
- pip
- A modern web browser
- Volatility 3 command-line tool

Additional Python packages are listed in `requirements.txt`.

## 3. Download the Project

Open PowerShell and clone the project repository.

```powershell
git clone YOUR_REPOSITORY_URL
cd ForenSight
```

Replace `YOUR_REPOSITORY_URL` with the actual GitHub repository URL.

## 4. Create a Virtual Environment

Create a Python virtual environment using Python 3.11.

```powershell
py -3.11 -m venv venv
```

A virtual environment keeps project dependencies separate from other Python installations.

## 5. Activate the Virtual Environment

Run:

```powershell
.\venv\Scripts\Activate.ps1
```

After activation, the terminal should display `(venv)`.

## 6. Install Python Dependencies

Upgrade pip:

```powershell
python -m pip install --upgrade pip
```

Install the required packages:

```powershell
pip install -r requirements.txt
```

## 7. Configure Environment Variables

The project includes an `.env.example` file that can be used as a reference.

ForenSight reads configuration from operating-system environment variables. It does not automatically load values from a `.env` file.

For local development, configure the variables in PowerShell:

```powershell
$env:FORENSIGHT_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"
$env:FORENSIGHT_HTTPS = "false"
```

The secret key must be kept private. Use a stable secret key for an existing installation rather than generating a new one every time the application starts.

These PowerShell environment variables remain available only in the current PowerShell session unless configured persistently.

For local development, `FORENSIGHT_HTTPS` should be set to `false`.

Never upload real secret keys or credentials to GitHub.

## 8. Install and Verify Volatility 3

ForenSight uses Volatility 3 for memory analysis.

Check whether the command is available:

```powershell
vol -h
```

Verify its executable location:

```powershell
Get-Command vol
```

If PowerShell cannot find the command, install or configure Volatility 3 and ensure its executable is available through PATH.

Memory analysis requires the `vol` command to be accessible to the application.

## 9. Initialize the Database — Fresh Install Only

For a completely new installation, initialize the main SQLite database:

```powershell
python database.py
```

Then initialize the IOC database tables:

```powershell
python -m ioc.init_db
```

The database is stored at:

```text
instance/forensics.db
```

**Important:** These commands are intended for a fresh installation. Do not run database initialization against an existing installation as a routine check. Review the database and backup requirements before performing any database maintenance.

## 10. Create the Administrator Account — Fresh Install Only

After initializing the database, create the first administrator account:

```powershell
python create_admin.py
```

Follow the prompts to enter:

- Administrator username
- Email address
- Password
- Password confirmation

The application validates the supplied information and stores the password using Argon2 hashing.

Administrator creation is intended for a new database without existing user accounts. If an account already exists, use the application's authenticated account-management process instead.

## 11. Start the Application

Activate the virtual environment, configure the required environment variables, and start ForenSight:

```powershell
python run.py
```

Open the application in a browser:

```text
http://127.0.0.1:5001
```

Log in using an existing account.

## 12. Run the Automated Tests

To execute the complete test suite:

```powershell
python -m unittest discover -s tests -t . -v
```

To execute the IOC access-control tests:

```powershell
python -m unittest tests.test_ioc_rbac -v
```

The test suite covers application authentication, authorization, evidence access, forensic analysis, case management, reporting, IOC management, and other application functionality.

## 13. Important Operational Notes

- Use a virtual environment for dependency isolation.
- Keep secret keys and credentials private.
- Back up the SQLite database before performing database maintenance.
- Do not initialize an existing database without reviewing the impact.
- Do not use the Flask development server as a production deployment server.
- Volatility must be accessible through the command line for memory analysis.
- IOC registration is manual; the application does not automatically extract indicators from forensic artifacts.
- ForenSight detections are investigative leads and should be reviewed by an analyst.

## 14. Conclusion

ForenSight provides a local environment for digital evidence management, forensic analysis, case investigation, IOC management, and report generation.

Follow the fresh-install instructions only when setting up a new database. For existing installations, preserve the current database and user accounts while performing routine application maintenance.
