# Password Cleanup Tool

A Python script that categorizes and cleans up exported password CSV files (e.g., from Chrome).

## Features

- **Filters passwords** by custom patterns (username/URL matching)
- **Detects local/LAN passwords** (192.168.x.x, 10.x.x.x, .local domains, etc.)
- **Identifies special URLs** (android://, ios://, chrome://, etc.)
- **Checks URL reachability** using fast, multithreaded socket connections
- **Detects domain migrations** - if a subdomain is dead but base domain works, follows redirects to find the new domain (e.g., neckermann.de → otto.de)
- **Rewrites migrated URLs** to point to the new working domain
- **Generates detailed logs** of all operations

## Installation

```bash
pip install -r requirements.txt
```

Or manually:
```bash
pip install requests
```

## Usage

```bash
python password_cleanup.py <input_csv> [options]
```

### Options

| Option | Default | Description |
|--------|---------|-------------|
| `-o, --output` | `output` | Output directory |
| `-t, --timeout` | `10` | Connection timeout in seconds |
| `-w, --workers` | CPU count × 4 | Number of parallel threads |
| `-f, --filter` | `filter.txt` | Filter file with patterns to exclude |

### Examples

```bash
# Basic usage
python password_cleanup.py passwords.csv

# Custom output directory and timeout
python password_cleanup.py passwords.csv -o results -t 5

# Use more threads for faster processing
python password_cleanup.py passwords.csv -w 100

# Use a different filter file
python password_cleanup.py passwords.csv -f my_filters.txt
```

## Input Format

The script expects a CSV file with the following columns:
- `name` - Entry name/title
- `url` - The URL for the password
- `username` - Username/email
- `password` - The password
- `note` - Optional notes

## Output Files

All output files are created in the output directory (default: `output/`):

| File | Description |
|------|-------------|
| `pws.csv` | Valid passwords with reachable URLs |
| `migrated_pws.csv` | Passwords with URLs migrated to new domains (note column contains original domain) |
| `dead_urls.csv` | Passwords with unreachable URLs |
| `local_pws.csv` | Passwords for local/LAN addresses |
| `special_urls.csv` | Passwords with special URL schemes (android://, etc.) |
| `filtered.csv` | Passwords matching filter patterns |
| `log.txt` | Complete log of all operations |

## Filter File Format

Create a `filter.txt` file with one pattern per line. Passwords are filtered if the URL or username contains any pattern (case-insensitive):

```
@company.com
internal-domain
@work.email
```

## How It Works

1. **Load filters** - Read patterns from filter file
2. **Categorize passwords** - Separate into filtered, local, special, and remote
3. **Check reachability** - For remote URLs:
   - Try TCP/SSL connection to the domain
   - If dead, try the base domain (e.g., `accounts.example.com` → `example.com`)
   - If base domain works, follow HTTP redirects to detect domain changes
   - Rewrite URLs to the final working domain
4. **Generate output** - Write categorized passwords to separate CSV files

## Domain Migration & Redirect Detection

The script handles these scenarios:

1. **Subdomain migration**: `accounts.thingiverse.com` → `thingiverse.com`
2. **Dead domain redirect**: `neckermann.de` (dead) → `otto.de`
3. **Reachable domain redirect**: `www.paket.de` (reachable but redirects) → `dhl.de`
4. **Combined**: Dead subdomain with base domain redirecting elsewhere

All migrated/redirected entries:
- Are saved to `migrated_pws.csv` (not `pws.csv`)
- Have their URLs rewritten to the new domain
- Include the original domain in the note column for reference

## Local Address Detection

The following are considered local/LAN addresses:
- Private IP ranges: `10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`
- Loopback: `127.x.x.x`, `localhost`
- Link-local: `169.254.x.x`
- Local domains: `.local`, `.lan`, `.home`, `.internal`
- Non-FQDN hostnames (no dots): `server`, `de-apps1`, `mastercontrol`

## Special URL Schemes

These URL schemes are categorized separately (not checked for reachability):
- `android://`
- `ios://`
- `app://`
- `chrome://`

## Performance

- Uses socket-level connections (faster than HTTP requests)
- Multithreaded processing (default: CPU cores × 4)
- Caches domain check results (each domain checked only once)
- HEAD requests for redirect detection (minimal data transfer)

## License

MIT
