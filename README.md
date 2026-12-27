# AD KILLER

Android DNS-based ad-domain blocker prototype.

## Current prototype
- Uses Android `VpnService` to route DNS requests for a virtual DNS address.
- Downloads the StevenBlack hosts list and keeps a small fallback domain list.
- Returns NXDOMAIN for domains on the blocklist.
- Sends other IPv4/UDP DNS queries to Cloudflare DNS (1.1.1.1), with the upstream socket protected from the VPN tunnel.

## Important limitations
This is an experimental debug build, not a finished or security-audited product.
- It currently handles only unfragmented IPv4/UDP DNS with one question.
- IPv6 DNS, TCP DNS, encrypted DNS (DoH/DoT), and some unusual DNS packet forms are not handled.
- DNS blocking cannot reliably remove ads served from the same domains as site/app content, and it cannot automatically skip or dismiss video ads inside apps such as YouTube.
- The VPN permission creates a local DNS-filtering tunnel. It does not send general browsing traffic through a remote VPN server.
- Compatibility, battery use, DNS reliability, and filtering effectiveness still require real-device testing.

## Build
GitHub Actions workflow **Android APK** builds a debug APK on pushes to `main` and manual workflow dispatches. The artifact is named `AD-KILLER-debug`.

## Privacy
The app downloads a public hosts blocklist and forwards allowed DNS queries to 1.1.1.1. Do not treat this prototype as a privacy-hardened DNS client.
