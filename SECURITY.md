# Security Policy

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public issue trackers, mailing lists, or
GitHub.**

crosvm is primarily shipped as part of ChromeOS and Android, and the
[GitHub repository](https://github.com/google/crosvm) is a read-only mirror. Security
vulnerabilities in crosvm are handled through Google's ChromeOS and Android Vulnerability Reward
Programs (VRPs), rather than GitHub Security Advisories or the OSS VRP.

To report a security vulnerability, submit it through the
[Google Bug Hunters VRP form](https://bughunters.google.com/report/vrp) and select the program that
matches the affected product:

- **[ChromeOS VRP](https://bughunters.google.com/about/rules/chrome-friends/chromeos-vulnerability-reward-program-rules)**:
  For vulnerabilities affecting ChromeOS (such as Crostini, ARCVM, or other ChromeOS VMs). Select
  **ChromeOS VRP** in the form.
- **[Android and Google Devices Security Reward Program](https://bughunters.google.com/about/rules/android-friends/android-and-google-devices-security-reward-program-rules)**:
  For vulnerabilities affecting Android (such as the Android Virtualization Framework (AVF) or
  TerminalApp) or supported Google devices. Select **Android & Devices VRP** in the form.

If a vulnerability affects both ChromeOS and Android, submit a single report to the program matching
the environment where you reproduced and demonstrated the impact (do not file duplicate reports to
both programs).

Please review the corresponding program rules before submitting to check scope, eligibility, and
report requirements (such as proof-of-concept and reproduction steps on supported devices).

For non-security bugs or feature requests, please use the
[public crosvm Issue Tracker](https://issuetracker.google.com/issues?q=status:open%20componentid:1161302).

**For Googlers**: See [go/crosvm/security](https://goto.google.com/crosvm/security) for the internal
vulnerability reporting and triage process.
