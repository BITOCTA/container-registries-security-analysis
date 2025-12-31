# Vulnerable Dockerfile (Log4Shell)

This Dockerfile creates a container image with a specific, high-severity vulnerability for targeted testing.

## Vulnerability

This image contains a Java application known to be vulnerable to **CVE-2021-44228 (Log4Shell)**. It downloads a pre-built, vulnerable Spring Boot application from a public repository.

Using this specific and well-known CVE allows for precise testing of a scanner's ability to detect critical, application-level vulnerabilities, as opposed to just broad OS-level CVEs. This aligns with the methodology for testing scanner detection and policy enforcement.
