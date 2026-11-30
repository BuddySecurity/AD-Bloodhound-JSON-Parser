# AD BloodHound HTML Report

> Turns BloodHound AD JSON exports into one offline HTML report showing security findings and object details.

Turn a BloodHound-style JSON export into **one self-contained HTML report** for
Active Directory security findings — no server, no database, no install beyond
Python. Open the file in any browser and get:

- An automated **findings page** (Kerberoasting, AS-REP roasting, unconstrained
  delegation, weak passwords, stale accounts, missing LAPS, dangerous ACLs,
  weak GPO delegation, and more), with severity and the exact affected objects.
- A **full object browser** for every Domain, User, Computer, Group, OU,
  Container, and GPO, with clickable links between related objects.
- An **advanced search/filter** that can query any property on any object.
- **Light / Dark / Navy themes** and a print/export-friendly layout.

Everything is embedded in one `.html` file — nothing is uploaded anywhere,
and the tool itself makes no network calls.

![Findings page screenshot](docs/screenshot-findings.png)

## Installation

You need **Python 3.8 or newer**. There is nothing else to install — the
script uses only Python's standard library.

### Windows

1. Install Python from [python.org/downloads](https://www.python.org/downloads/).
   On the first install screen, **check "Add python.exe to PATH"** before
   clicking Install.
2. Install [Git for Windows](https://git-scm.com/downloads/win) (or download
   the repo as a ZIP from the green "Code" button on GitHub instead).
3. Open **Command Prompt** or **PowerShell** and run:
   ```bat
   git clone https://github.com/BuddySecurity/ad-bloodhound-html-report.git
   cd ad-bloodhound-html-report
   py generate_report.py -i sample_data -o demo_report.html
   ```
4. Double-click `demo_report.html` to open it in your browser.

### macOS

macOS usually ships with Python 3 already. Open **Terminal** and run:

```bash
python3 --version
```

If that prints `Python 3.x.x`, you're set. If it errors, install Python via
[python.org/downloads](https://www.python.org/downloads/) or with
[Homebrew](https://brew.sh/): `brew install python3`.

Then:

```bash
git clone https://github.com/BuddySecurity/ad-bloodhound-html-report.git
cd ad-bloodhound-html-report
python3 generate_report.py -i sample_data -o demo_report.html
open demo_report.html
```

### Linux

Most distributions already include Python 3. If not, install it with your
package manager, e.g. `sudo apt install python3 git` (Debian/Ubuntu) or
`sudo dnf install python3 git` (Fedora).

```bash
git clone https://github.com/BuddySecurity/ad-bloodhound-html-report.git
cd ad-bloodhound-html-report
python3 generate_report.py -i sample_data -o demo_report.html
xdg-open demo_report.html   # or just open the file in your file manager
```

## Using it on your own data

Point it at the folder containing your BloodHound-style JSON export files
(`domains.json`, `users.json`, `computers.json`, `groups.json`, `ous.json`,
`gpos.json`, `containers.json` — any subset works, missing types are skipped):

```bash
python3 generate_report.py -i /path/to/bloodhound_export -o report.html
```

Files are matched by their BloodHound `meta.type` field, with a filename
fallback, so they don't need to be named exactly as above.

```
usage: generate_report.py [-h] [-i INPUT_DIR] [--files FILE [FILE ...]] [-o OUTPUT]
                           [-t TEMPLATE] [--title TITLE] [-q]

options:
  -i, --input-dir DIR     Directory containing BloodHound-style .json export files
  --files FILE [FILE ...] Explicit list of .json files to load (combinable with -i)
  -o, --output PATH       Output HTML file path (default: ad_report.html)
  -t, --template PATH     Path to report_template.html (default: alongside the script)
  --title TITLE           Custom <title> for the generated report
  -q, --quiet             Suppress progress output
```

### Where does the data come from?

Any collector that produces BloodHound's JSON export shape works, e.g.
[SharpHound](https://github.com/SpecterOps/SharpHound) or
[BloodHound Community Edition](https://github.com/SpecterOps/BloodHound)
("Data Collection" exports), or anything emitting the same
`{"data": [...], "meta": {"type": "...", ...}}` structure.

This project only reads JSON files you already have — it does not collect
data, does not query Active Directory, and makes no network connections.
Only use it against data you're authorized to review.

## Repository layout

```
.
├── generate_report.py     # the CLI you run
├── report_template.html   # HTML/CSS/JS shell the CLI fills in with your data
├── sample_data/           # small, entirely fictitious demo dataset
├── tools/
│   └── generate_sample_data.py   # regenerates the fictitious demo dataset
└── docs/                  # screenshots used in this README
```

## Security & privacy notes

- The generated report is a **plain HTML file containing your full dataset**.
  Treat it as sensitively as the AD export it came from — don't commit a real
  report to a public repo or host it somewhere public.
- The tool makes no network requests and writes only the one output file you
  asked for.

## License

[MIT](LICENSE)

## Contributing

Issues and PRs welcome — extra finding categories, support for other
collector formats (e.g. AzureHound), and UI accessibility improvements are
all good starting points.
