# Security policy

## Reporting a vulnerability

Please report security vulnerabilities privately through GitHub's private
vulnerability reporting for this repository (the "Report a vulnerability"
button under the repository's Security tab), rather than opening a public
issue. Please include steps to reproduce and the version or commit affected.

We will acknowledge reports as promptly as we can and will coordinate
disclosure with you. Please do not include secrets, credentials, or personal
data in a report.

## Scope

QuarantineCheck runs in your CI with the Python standard library only and
makes no network requests. Reports about the tool itself — for example,
crafted JUnit XML or manifests that cause it to crash, hang, or silently
suppress a failure it should block on — are in scope. A passing
QuarantineCheck run is not a guarantee that a test suite is healthy; see
the limitations in the README.
