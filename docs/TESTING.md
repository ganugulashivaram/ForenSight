# ForenSight Testing Documentation

## 1. Introduction

ForenSight includes automated tests to check important application features and security controls.

The tests help verify authentication, authorization, evidence access, case management, forensic analysis, threat detection, IOC management, and report access.

This document explains how to run the tests and understand the results.

## 2. Testing Framework

The project uses Python's `unittest` framework.

The tests are stored in the `tests` directory.

The main test modules include:

- `test_analysis_rbac.py`
- `test_auth_security.py`
- `test_case_rbac.py`
- `test_evidence_rbac.py`
- `test_ioc_rbac.py`
- `test_report_rbac.py`
- `test_threat_detection_engine.py`
- `test_timeline_rbac.py`

## 3. Test Environment

The recommended test environment is:

- Windows 10 or Windows 11
- Python 3.11
- Project virtual environment
- Installed project dependencies

Activate the virtual environment before running tests:

```powershell
.\venv\Scripts\Activate.ps1
```

## 4. Running the Complete Test Suite

From the ForenSight project root directory, run:

```powershell
python -m unittest discover -s tests -t . -v
```

This command discovers the test modules and runs the available tests.

The `-v` option displays individual test names and their results.

## 5. Running Individual Test Modules

You can also run individual test modules.

**Authentication security tests:**

```powershell
python -m unittest tests.test_auth_security -v
```

**Case authorization tests:**

```powershell
python -m unittest tests.test_case_rbac -v
```

**Evidence authorization tests:**

```powershell
python -m unittest tests.test_evidence_rbac -v
```

**IOC authorization tests:**

```powershell
python -m unittest tests.test_ioc_rbac -v
```

**Report authorization tests:**

```powershell
python -m unittest tests.test_report_rbac -v
```

**Threat detection tests:**

```powershell
python -m unittest tests.test_threat_detection_engine -v
```

**Timeline authorization tests:**

```powershell
python -m unittest tests.test_timeline_rbac -v
```

**Analysis authorization tests:**

```powershell
python -m unittest tests.test_analysis_rbac -v
```

## 6. Test Coverage Areas

### 6.1 Authentication Security

Authentication tests check:

- Valid login.
- Invalid password handling.
- Inactive account handling.
- Failed login attempt tracking.
- Account lockout.
- Expired lockout handling.
- Login attempt reset after successful login.
- Logout behavior.
- CSRF protection for authentication forms.

### 6.2 Role-Based Access Control

Authorization tests check whether users can access application features according to their roles and case memberships.

### 6.3 Evidence Management

Evidence tests check access restrictions and evidence-related authorization.

### 6.4 Case Management

Case tests check access to investigation cases and membership restrictions.

### 6.5 Threat Detection

Threat detection tests check detection logic and selected security findings.

These include repeated failed logon detection and duplicate detection prevention.

### 6.6 Report Access

Report tests check authorization for forensic report operations.

### 6.7 Timeline Access

Timeline tests check whether users can access only the investigation events they are authorized to view.

### 6.8 IOC Management

IOC authorization tests cover:

- Manual IOC registration.
- Indicator type and value validation.
- Indicator normalization.
- Duplicate prevention within the same case, type, and normalized value.
- Role-based creation and modification permissions.
- Case-level access restrictions.
- Read-only auditor permissions.
- IOC record access controls.

These tests validate application behavior and authorization rules. They do not establish that an IOC is malicious.

## 7. Latest Validated Test Result

The latest recorded full regression test run completed successfully:

```text
Ran 119 tests
OK
```

This result represents the last recorded full test run. The number of tests and results may change as the project develops.

The IOC authorization test module was also previously verified independently with 29 passing tests.

## 8. Interpreting Test Results

A successful test run displays:

```text
Ran <number> tests

OK
```

A failed test run displays failure or error details.

When a test fails:

1. Read the failing test name.
2. Identify the relevant application module.
3. Review the failure message and traceback.
4. Correct the underlying issue.
5. Run the affected test module again.
6. Run the complete test suite after the correction.

## 9. Testing Limitations

Automated tests help verify expected application behavior, but they do not guarantee complete application security or production readiness.

Additional manual testing, security review, and deployment testing are necessary before production use.

## 10. Conclusion

ForenSight uses automated unit and authorization tests to validate important application functionality and security controls.

The test suite supports regression testing as new forensic analysis, case management, reporting, and IOC management features are introduced.
