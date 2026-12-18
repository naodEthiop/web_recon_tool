
# Web Recon Tool

## Overview
The **Web Recon Tool** is a Go command-line reconnaissance tool for security researchers and developers. It resolves a target, enumerates subdomains, checks HTTP responses, scans ports, discovers directories and looks up known issues, all from a single CLI, and can write the results to a Markdown report.

## Features
- **IP Resolution:** Resolve the target hostname to an IP address for Shodan lookups.
- **Port Scanning:** Quickly identify open ports on the target host.
- **Vulnerability Checking:** Run Nmap vulnerability scripts against open ports and look up the host on Shodan.
- **Subdomain Enumeration:** Discover subdomains associated with the target domain.
- **Directory Discovery:** Find hidden directories on the target web server.
- **HTTP Check:** Validate the HTTP response of the target.
- **Markdown Report:** Save subdomains, open ports, vulnerabilities and directories to `<domain>_report.md`.

## Getting Started

### Prerequisites
- Go 1.20 or later.
- Nmap installed and on your `PATH` (used by `vulncheck`, `report` and both `mode` options).
- A Shodan API key (required by `vulncheck`, `report` and both `mode` options; if `SHODAN_API_KEY` is not set, the run stops at the first open port).
- Linux is recommended.

### Installation
Install with `go install` (the binary is named `web_recon_tool` and goes into your Go bin directory):
```bash
go install github.com/naodEthiop/web_recon_tool@latest
```

Or build from source:
```bash
git clone https://github.com/naodEthiop/web_recon_tool.git
cd web_recon_tool
go build -o web_recon_tool .
```

Set your Shodan API key as an environment variable:
```bash
export SHODAN_API_KEY=your_shodan_api_key          # Linux / macOS
$env:SHODAN_API_KEY="your_shodan_api_key"          # Windows PowerShell
```

### Usage
```bash
web_recon_tool <command> <host>
web_recon_tool mode --mode <full|less> --host <host>
```

#### Commands:
- `portscan <host>`: Perform a port scan on the target host.
- `vulncheck <host>`: Check for common vulnerabilities on the target host.
- `subdomain <host>`: Enumerate subdomains of the target host.
- `dir <host>`: Discover directories of the target host.
- `httpcheck <host>`: Check HTTP response.
- `report <host>`: Run the port scan, subdomain enumeration, directory discovery and vulnerability check, then write `<host>_report.md`.
- `mode --mode full --host <host>`: HTTP check, port scan, subdomain enumeration, directory discovery and vulnerability check, then write `<host>_report.md`.
- `mode --mode less --host <host>`: Port scan and vulnerability check only.

Run `web_recon_tool` with no arguments to print the usage text.

#### Examples:
```bash
web_recon_tool portscan example.com
web_recon_tool mode --mode full --host example.com
web_recon_tool report example.com
```

#### Report format
`report` writes a Markdown file with these sections:
```markdown
# Report for example.com

## Subdomain Enumeration:
- <subdomain>.example.com: <status>

## Open Ports:
- Port <number>: open

## Vulnerabilities:
- Port <number>:
  * <description>
    Details: <details>

## Directory Discovery:
- Found directory: <target>/<directory>
```

## Responsible use
Only scan systems you own or have written permission to test. Unauthorized scanning may be illegal.

## Contributing
Contributions are welcome! If you have suggestions for improvements or new features, please open an issue or submit a pull request.

## License
This project is licensed under the [MIT License](LICENSE).

## Author
Fkremariam Fentahun ([@naodEthiop](https://github.com/naodEthiop))
Email: fkremariamfentahun66@gmail.com
Telegram: @naodbuilds



