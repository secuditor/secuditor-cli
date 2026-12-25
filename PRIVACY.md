# Privacy Policy

**Secuditor CLI** is an open-source, cross-platform Python library and command-line diagnostic security tool that runs locally on your device.
It does **not** collect, track, or transmit telemetry or locally analyzed system information to Secuditor servers. The library is designed to minimize external communication and keep security analysis within your local environment.

## Local Data Processing

During security audits, **Secuditor CLI** may access locally available technical information required to perform the requested checks across Windows, Linux, and macOS. This may include system configuration, running processes, installed applications, network settings, security services, shared folders, file permission metadata, credential store protection status, certificates, and other security-related information. All of this information is processed locally as part of the requested analysis.

**Secuditor CLI** is designed to avoid reading or exposing sensitive user secrets:
- It does not extract or output saved passwords, credential hashes, Wi-Fi passphrases, browser history, or network packet payloads.
- Audit results are printed to standard output (`stdout`) by default and are only written to disk when you explicitly specify `-o` / `--output <PATH>`.
- Certain OS-native checks (such as Windows `secedit` policy export or macOS `security verify-cert`) may use short-lived local temporary files that are removed automatically upon completion.

## External Communications with Secuditor

**Secuditor CLI** does **not** phone home or communicate with Secuditor servers for telemetry, update checks, or resource downloads. Package updates are managed solely by your Python package manager (such as `pip`) when you choose to upgrade.

## Third-Party Online Checks

Most checks in **Secuditor CLI** operate entirely offline. Certain network diagnostic modules initiate limited outbound connections when you run them (or when running `-all` / `--audit`):
- **Gateway Discovery (`-dgm` / `--gateway`)**: Performs an optional HTTPS lookup to `https://api.ipify.org` to determine your external IP address for NAT detection.
- **SSL/TLS Interception (`-ssl` / `--intercep`)**: Initiates TLS handshakes (by default probing `www.google.com`, `www.microsoft.com`, and `www.cloudflare.com` on port `443`, or a custom target host) to inspect presented certificate chains against the OS trust store and public WebPKI roots.

When these checks are performed, the contacted third-party services may receive your public IP address and standard technical metadata normally transmitted as part of an Internet connection. Secuditor does not control the privacy practices or data-handling policies of third-party service providers.
