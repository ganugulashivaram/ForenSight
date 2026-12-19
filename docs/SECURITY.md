# ForenSight Security Documentation



## 1. Introduction



ForenSight includes security controls to protect user accounts, investigation records, and digital evidence.



This document describes the security features implemented in the application and explains their limitations.



## 2. Authentication



ForenSight uses Flask-Login to manage user authentication and sessions.



The authentication module supports:



- User login and logout.

- Registration requests.

- Administrator approval of new investigator accounts.

- Active and inactive account checks.

- Login session management.



Only authenticated users can access protected application pages and APIs.



## 3. Password Security



ForenSight uses Argon2 for password hashing.



Important password security controls include:



- Passwords are stored as hashes rather than plain text.

- Password verification uses the Argon2 password hashing library.

- Password length is validated during account creation and login.

- Registration requests remain pending until administrator approval.



## 4. Login Protection



The application includes protection against repeated failed login attempts.



Current settings:



- Maximum failed login attempts: 5.

- Account lockout duration: 15 minutes.



After the configured number of failed attempts, the account is temporarily locked.



Successful login resets the failed attempt counter.



## 5. Role-Based Access Control



ForenSight supports three user roles.



**ADMIN**



Administrators have broad access to application management, investigation cases, and user administration.



**INVESTIGATOR**



Investigators can perform authorized forensic activities and access investigation cases assigned to them.



**AUDITOR**



Auditors can review authorized investigation information and records without receiving the same modification permissions as administrators and investigators.



Access is checked through role-based authorization and case membership rules.



## 6. Case and Evidence Access



The application checks whether a user is allowed to access a case or evidence record.



Important rules include:



- Administrators can access existing cases and evidence.

- Investigators and auditors are restricted according to case membership.

- Evidence linked to multiple cases requires appropriate access to every linked case.

- Evidence that is not linked to a case is restricted to administrators.



These checks help prevent unauthorized access to investigation records.



## 7. IOC Management Security



ForenSight includes an IOC Management module for manually registering and managing indicators of compromise.



Supported indicator types include:



- IP addresses

- Domains

- URLs

- MD5 hashes

- SHA-1 hashes

- SHA-256 hashes

- SHA-512 hashes



Security controls include:



- Authentication requirements for IOC operations.

- Role-based authorization for creating and updating indicators.

- Case-level access checks.

- Indicator normalization before storage.

- Duplicate prevention within the same case, indicator type, and normalized value.

- Audit records for supported IOC management activities.

- Read-only access for auditors.



IOC registration and modification are restricted according to user roles and case access permissions.



IOC Management does not automatically extract indicators from forensic artifacts or independently determine whether an indicator is malicious. Analysts must review indicators and their associated evidence.



## 8. CSRF Protection



ForenSight uses Flask-WTF CSRF protection.



CSRF protection helps prevent unauthorized requests made through a user's authenticated browser session.



The application requires valid CSRF tokens for protected form submissions.



## 9. Session Security



The application uses Flask-Login session management.



Configured session security settings include:



- HttpOnly session cookies.

- SameSite Lax cookie policy.

- Secure cookies when HTTPS mode is enabled.

- Strong session protection.

- Fresh login sessions.

- Remember-me functionality disabled during login.



For HTTPS deployments, the `FORENSIGHT_HTTPS` environment setting must be configured appropriately.



## 10. Evidence Integrity



ForenSight calculates SHA-256 hashes when evidence is registered.



The application uses these hashes to check whether evidence files have changed.



Evidence verification can return the following results:



- VERIFIED

- COMPROMISED

- MISSING



The verification process compares the current file hash with the originally registered hash.



A matching hash confirms that the checked file matches its registered hash. It does not prove that the file was never modified before registration.



## 11. Evidence File Protection



The application applies read-only file permissions after evidence upload.



This provides an additional application-level safeguard against accidental modification.



However, it is not complete protection against changes made by an administrator or another process with sufficient system permissions.



## 12. Audit Records



ForenSight maintains audit records for important evidence and investigation activities.



Examples include:



- Evidence uploads.

- Evidence integrity verification.

- Memory analysis.

- Event log analysis.

- Network analysis.

- Threat detection.

- Case activity.

- Supported IOC management activities.



These records help investigators review important actions performed during an investigation.



## 13. Forensic Analysis Security



Memory analysis uses an approved Volatility 3 plugin list.



The application validates requested plugins before execution.



Analysis execution also uses subprocess argument lists without enabling shell execution and applies execution time limits.



Evidence integrity is checked before supported forensic analysis operations.



Network and event log analysis also perform evidence integrity checks before processing evidence.



## 14. Report Integrity



ForenSight generates PDF reports and calculates SHA-256 hashes for the generated files.



Report verification compares the current PDF hash with the hash stored in the database.



This helps identify changes to generated reports.



The database containing the stored hashes must also be protected. A database modification could affect the reliability of report verification.



## 15. Environment Configuration



The application requires a unique `FORENSIGHT_SECRET_KEY` with at least 32 characters.



The application reads configuration from operating-system environment variables. It does not automatically load values from a `.env` file.



For local PowerShell development, the variables can be configured in the current session:



```powershell

$env:FORENSIGHT_SECRET_KEY = "your-secure-random-secret"

$env:FORENSIGHT_HTTPS = "false"

```



Use a securely generated secret key and keep it private.



Do not upload real secret keys, credentials, or private environment configuration files to public repositories.



For HTTPS deployments, configure the application and hosting environment correctly before enabling secure cookies.



## 16. Security Limitations



The following limitations should be considered:



- SHA-256 verification does not prove the history or authenticity of evidence before registration.

- Read-only file permissions do not guarantee complete evidence immutability.

- Application-level audit records are not equivalent to an independently protected audit system.

- Threat detection findings require human review.

- IOC registration is manual and does not automatically extract or classify indicators.

- PDF report verification depends on the integrity of the stored database hash.

- The local development server is not intended for direct production deployment.

- Further security testing and review are required before production use.



## 17. Security Recommendations



For safer operation:



- Use a strong and unique secret key.

- Keep passwords and credentials private.

- Use HTTPS when deploying outside a local development environment.

- Restrict access to evidence and database files.

- Maintain secure backups.

- Keep dependencies updated.

- Review audit records regularly.

- Verify evidence before analysis.

- Review forensic findings before making conclusions.

- Perform additional security testing before deployment.



## 18. Conclusion



ForenSight implements authentication, role-based authorization, password hashing, CSRF protection, evidence integrity checks, case-level access restrictions, IOC management controls, and audit records.



These controls provide a foundation for a digital forensics and incident investigation platform. However, they do not replace independent security assessments, secure deployment practices, or analyst review.

