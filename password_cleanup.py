#!/usr/bin/env python3
"""
Password CSV cleanup script.
Categorizes passwords into local, dead URLs, and valid passwords.
"""

import argparse
import csv
import os
import re
import socket
import ssl
import sys
from urllib.parse import urlparse
from typing import Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
import requests
from requests.exceptions import RequestException


class Logger:
    """Logger that writes to both console and a log file."""

    def __init__(self, log_file: str = None):
        self.log_file = log_file
        self.lock = Lock()
        if log_file:
            # Clear log file
            with open(log_file, 'w', encoding='utf-8') as f:
                pass

    def log(self, message: str, end: str = '\n', flush: bool = False):
        with self.lock:
            print(message, end=end, flush=flush)
            if self.log_file:
                with open(self.log_file, 'a', encoding='utf-8') as f:
                    f.write(message + end)


# Private IP ranges (RFC 1918) and other local patterns
PRIVATE_IP_PATTERNS = [
    re.compile(r'^10\.'),                           # 10.0.0.0/8
    re.compile(r'^172\.(1[6-9]|2[0-9]|3[0-1])\.'),  # 172.16.0.0/12
    re.compile(r'^192\.168\.'),                     # 192.168.0.0/16
    re.compile(r'^127\.'),                          # Loopback
    re.compile(r'^169\.254\.'),                     # Link-local
]

LOCAL_DOMAIN_SUFFIXES = ['.local', '.localhost', '.lan', '.home', '.internal']

SPECIAL_URL_SCHEMES = ['android://', 'ios://', 'app://', 'chrome://']


def is_local_address(url: str) -> bool:
    """Check if a URL points to a local/private address."""
    try:
        parsed = urlparse(url)
        host = parsed.hostname or parsed.path

        if not host:
            return False

        # Remove port if present in host
        if ':' in host:
            host = host.split(':')[0]

        # Check for localhost
        if host in ('localhost', '127.0.0.1', '::1'):
            return True

        # Check for local domain suffixes
        for suffix in LOCAL_DOMAIN_SUFFIXES:
            if host.endswith(suffix):
                return True

        # Check for private IP ranges
        for pattern in PRIVATE_IP_PATTERNS:
            if pattern.match(host):
                return True

        # Check for non-FQDN hostnames (no dots = local server name)
        # e.g., "de-apps1", "server", "mastercontrol"
        if '.' not in host:
            return True

        return False
    except Exception:
        return False


def is_special_url(url: str) -> bool:
    """Check if a URL uses a special scheme (android://, ios://, etc.)."""
    for scheme in SPECIAL_URL_SCHEMES:
        if url.startswith(scheme):
            return True
    return False


def extract_domain(url: str) -> Optional[str]:
    """Extract the domain/host from a URL for deduplication."""
    try:
        # Special URLs are handled separately
        if is_special_url(url):
            return None

        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port

        if host:
            return f"{host}:{port}" if port else host
        return None
    except Exception:
        return None


def get_final_redirect_domain(url: str, timeout: int = 10) -> Optional[str]:
    """Follow redirects and return the final domain if different from original."""
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    }

    # Try the original URL first
    try:
        response = requests.head(url, timeout=timeout, allow_redirects=True, headers=headers)
        return urlparse(response.url).hostname
    except RequestException:
        pass

    # Try GET if HEAD fails
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=True, headers=headers, stream=True)
        return urlparse(response.url).hostname
    except RequestException:
        pass

    # Try HTTP instead of HTTPS (some sites only work on HTTP initially)
    parsed = urlparse(url)
    if parsed.scheme == 'https':
        http_url = url.replace('https://', 'http://', 1)
        try:
            response = requests.head(http_url, timeout=timeout, allow_redirects=True, headers=headers)
            return urlparse(response.url).hostname
        except RequestException:
            pass

        try:
            response = requests.get(http_url, timeout=timeout, allow_redirects=True, headers=headers, stream=True)
            return urlparse(response.url).hostname
        except RequestException:
            pass

    return None


def get_base_domain(domain: str) -> Optional[str]:
    """Extract base domain from a subdomain (e.g., accounts.thingiverse.com -> thingiverse.com)."""
    # Remove port if present
    if ':' in domain:
        domain = domain.split(':')[0]

    parts = domain.split('.')

    # Need at least 3 parts to have a subdomain (sub.domain.tld)
    if len(parts) < 3:
        return None

    # Handle common multi-part TLDs (co.uk, com.au, etc.)
    common_double_tlds = ['co.uk', 'com.au', 'co.nz', 'co.jp', 'com.br', 'co.in']
    suffix = '.'.join(parts[-2:])

    if suffix in common_double_tlds and len(parts) >= 4:
        # e.g., accounts.example.co.uk -> example.co.uk
        return '.'.join(parts[-3:])
    else:
        # e.g., accounts.thingiverse.com -> thingiverse.com
        return '.'.join(parts[-2:])


def is_url_reachable(url: str, timeout: int = 10) -> bool:
    """Check if a URL's host is reachable via TCP connection or HTTP request."""
    try:
        # Handle non-http URLs
        if not url.startswith(('http://', 'https://')):
            return False

        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port

        if not host:
            return False

        # Determine port
        if port is None:
            port = 443 if parsed.scheme == 'https' else 80

        # Try to establish a TCP connection
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)

        try:
            # For HTTPS, try with SSL verification first
            if parsed.scheme == 'https':
                try:
                    context = ssl.create_default_context()
                    ssl_sock = context.wrap_socket(sock, server_hostname=host)
                    ssl_sock.connect((host, port))
                    ssl_sock.close()
                    return True
                except ssl.SSLError:
                    # SSL verification failed, try without verification
                    # (site may use non-standard CA, e.g., government sites)
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(timeout)
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    ssl_sock = context.wrap_socket(sock, server_hostname=host)
                    ssl_sock.connect((host, port))
                    ssl_sock.close()
                    return True
            else:
                sock.connect((host, port))
                sock.close()
                return True
        except (socket.timeout, socket.error, ssl.SSLError, OSError):
            # Socket failed, try HTTP request as fallback
            # Some sites only respond to HTTP or require specific headers
            try:
                headers = {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                }
                # Try HTTP first (some sites redirect HTTP -> HTTPS)
                response = requests.head(
                    f"http://{host}/",
                    timeout=timeout,
                    allow_redirects=True,
                    headers=headers
                )
                return True
            except RequestException:
                return False
        finally:
            try:
                sock.close()
            except:
                pass

    except Exception:
        return False


# Common weak passwords
COMMON_WEAK_PASSWORDS = {
    'password', 'password1', 'password123', '123456', '12345678', '123456789',
    'qwerty', 'abc123', 'monkey', 'master', 'dragon', 'letmein', 'login',
    'admin', 'welcome', 'shadow', 'sunshine', 'princess', 'football', 'baseball',
    'iloveyou', 'trustno1', 'superman', 'batman', 'passw0rd', 'qwerty123',
}


def analyze_password_strength(password: str) -> dict:
    """Analyze password strength and return metrics."""
    length = len(password)
    has_upper = bool(re.search(r'[A-Z]', password))
    has_lower = bool(re.search(r'[a-z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_special = bool(re.search(r'[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\;\'`~]', password))

    # Calculate strength category
    variety = sum([has_upper, has_lower, has_digit, has_special])

    if length < 6:
        strength = 'very_weak'
    elif length < 8:
        strength = 'weak'
    elif length < 12 and variety < 3:
        strength = 'medium'
    elif length >= 12 and variety >= 3:
        strength = 'strong'
    else:
        strength = 'medium'

    return {
        'length': length,
        'has_upper': has_upper,
        'has_lower': has_lower,
        'has_digit': has_digit,
        'has_special': has_special,
        'variety': variety,
        'strength': strength,
    }


def generate_statistics(all_passwords: list, output_dir: str, logger: Logger):
    """Generate comprehensive password statistics."""

    stats_file = os.path.join(output_dir, 'stats.txt')

    # Collect data
    passwords_by_value: dict[str, list] = {}  # password -> list of (domain, username)
    usernames_count: dict[str, int] = {}
    email_domains: dict[str, int] = {}
    password_lengths: list[int] = []
    strength_counts = {'very_weak': 0, 'weak': 0, 'medium': 0, 'strong': 0}
    char_variety = {'upper': 0, 'lower': 0, 'digit': 0, 'special': 0}

    security_issues = {
        'password_equals_username': [],
        'very_short': [],  # < 6 chars
        'common_weak': [],
        'duplicates': [],  # same site + username + password
    }

    seen_entries: dict[str, list] = {}  # (domain, username, password) -> rows

    for row in all_passwords:
        url = row.get('url', '')
        username = row.get('username', '')
        password = row.get('password', '')
        domain = extract_domain(url) or url

        if not password:
            continue

        # Password reuse tracking
        if password not in passwords_by_value:
            passwords_by_value[password] = []
        passwords_by_value[password].append((domain, username))

        # Username counting
        if username:
            usernames_count[username] = usernames_count.get(username, 0) + 1
            # Email domain extraction
            if '@' in username:
                email_domain = username.split('@')[1].lower()
                email_domains[email_domain] = email_domains.get(email_domain, 0) + 1

        # Password strength analysis
        strength_info = analyze_password_strength(password)
        password_lengths.append(strength_info['length'])
        strength_counts[strength_info['strength']] += 1
        if strength_info['has_upper']:
            char_variety['upper'] += 1
        if strength_info['has_lower']:
            char_variety['lower'] += 1
        if strength_info['has_digit']:
            char_variety['digit'] += 1
        if strength_info['has_special']:
            char_variety['special'] += 1

        # Security issues
        if password.lower() == username.lower() and username:
            security_issues['password_equals_username'].append((domain, username))

        if len(password) < 6:
            security_issues['very_short'].append((domain, username, password))

        if password.lower() in COMMON_WEAK_PASSWORDS:
            security_issues['common_weak'].append((domain, username, password))

        # Duplicate detection
        entry_key = f"{domain}|{username}|{password}"
        if entry_key not in seen_entries:
            seen_entries[entry_key] = []
        seen_entries[entry_key].append(row)

    # Find duplicates
    for key, entries in seen_entries.items():
        if len(entries) > 1:
            parts = key.split('|')
            security_issues['duplicates'].append({
                'domain': parts[0],
                'username': parts[1],
                'count': len(entries)
            })

    # Password reuse (used on multiple sites)
    reused_passwords = {pw: sites for pw, sites in passwords_by_value.items()
                        if len(set(s[0] for s in sites)) > 1}  # Different domains

    # Write stats file
    with open(stats_file, 'w', encoding='utf-8') as f:
        f.write("=" * 60 + "\n")
        f.write("PASSWORD STATISTICS REPORT\n")
        f.write("=" * 60 + "\n\n")

        f.write("SCOPE\n")
        f.write("-" * 40 + "\n")
        f.write("This report analyzes passwords from:\n")
        f.write("  - Valid passwords (pws.csv)\n")
        f.write("  - Migrated passwords (migrated_pws.csv)\n")
        f.write("\n")
        f.write("Excluded from analysis:\n")
        f.write("  - Filtered passwords\n")
        f.write("  - Local/LAN passwords\n")
        f.write("  - Special URLs (android://, etc.)\n")
        f.write("  - Dead URLs\n")
        f.write("  - Duplicate entries (moved to duplicates.csv)\n")
        f.write("\n")

        # General stats
        f.write("GENERAL STATISTICS\n")
        f.write("-" * 40 + "\n")
        f.write(f"Total entries analyzed: {len(all_passwords)}\n")
        f.write(f"Unique passwords: {len(passwords_by_value)}\n")
        f.write(f"Unique usernames: {len(usernames_count)}\n")
        f.write(f"Average password length: {sum(password_lengths)/len(password_lengths):.1f}\n" if password_lengths else "")
        f.write("\n")

        # Password strength distribution
        f.write("PASSWORD STRENGTH DISTRIBUTION\n")
        f.write("-" * 40 + "\n")
        total = sum(strength_counts.values()) or 1
        f.write(f"Very Weak (<6 chars):  {strength_counts['very_weak']:4d} ({strength_counts['very_weak']/total*100:.1f}%)\n")
        f.write(f"Weak (6-7 chars):      {strength_counts['weak']:4d} ({strength_counts['weak']/total*100:.1f}%)\n")
        f.write(f"Medium (8-11 chars):   {strength_counts['medium']:4d} ({strength_counts['medium']/total*100:.1f}%)\n")
        f.write(f"Strong (12+ chars):    {strength_counts['strong']:4d} ({strength_counts['strong']/total*100:.1f}%)\n")
        f.write("\n")

        # Character variety
        f.write("CHARACTER VARIETY (passwords containing)\n")
        f.write("-" * 40 + "\n")
        f.write(f"Uppercase letters: {char_variety['upper']:4d} ({char_variety['upper']/total*100:.1f}%)\n")
        f.write(f"Lowercase letters: {char_variety['lower']:4d} ({char_variety['lower']/total*100:.1f}%)\n")
        f.write(f"Digits:            {char_variety['digit']:4d} ({char_variety['digit']/total*100:.1f}%)\n")
        f.write(f"Special chars:     {char_variety['special']:4d} ({char_variety['special']/total*100:.1f}%)\n")
        f.write("\n")

        # Password reuse
        f.write("PASSWORD REUSE (same password on multiple sites)\n")
        f.write("-" * 40 + "\n")
        f.write(f"Passwords reused across sites: {len(reused_passwords)}\n\n")

        if reused_passwords:
            # Sort by number of sites
            sorted_reused = sorted(reused_passwords.items(), key=lambda x: len(set(s[0] for s in x[1])), reverse=True)[:10]
            f.write("Top 10 most reused passwords:\n")
            for i, (pw, sites) in enumerate(sorted_reused, 1):
                unique_domains = set(s[0] for s in sites)
                masked_pw = pw[:2] + '*' * (len(pw) - 4) + pw[-2:] if len(pw) > 4 else '****'
                f.write(f"  {i}. {masked_pw} - used on {len(unique_domains)} sites:\n")
                for domain in list(unique_domains)[:5]:
                    f.write(f"      - {domain}\n")
                if len(unique_domains) > 5:
                    f.write(f"      ... and {len(unique_domains) - 5} more\n")
            f.write("\n")

        # Username statistics
        f.write("USERNAME STATISTICS\n")
        f.write("-" * 40 + "\n")
        sorted_usernames = sorted(usernames_count.items(), key=lambda x: x[1], reverse=True)[:10]
        f.write("Top 10 most used usernames:\n")
        for username, count in sorted_usernames:
            f.write(f"  {count:4d}x  {username}\n")
        f.write("\n")

        # Email domain distribution
        if email_domains:
            f.write("EMAIL DOMAIN DISTRIBUTION\n")
            f.write("-" * 40 + "\n")
            sorted_domains = sorted(email_domains.items(), key=lambda x: x[1], reverse=True)[:10]
            for domain, count in sorted_domains:
                f.write(f"  {count:4d}x  @{domain}\n")
            f.write("\n")

        # Security concerns
        f.write("=" * 60 + "\n")
        f.write("SECURITY CONCERNS\n")
        f.write("=" * 60 + "\n\n")

        # Password equals username
        f.write(f"Password equals username: {len(security_issues['password_equals_username'])}\n")
        if security_issues['password_equals_username']:
            for domain, username in security_issues['password_equals_username'][:10]:
                f.write(f"  - {domain} ({username})\n")
            if len(security_issues['password_equals_username']) > 10:
                f.write(f"  ... and {len(security_issues['password_equals_username']) - 10} more\n")
        f.write("\n")

        # Very short passwords
        f.write(f"Very short passwords (<6 chars): {len(security_issues['very_short'])}\n")
        if security_issues['very_short']:
            for domain, username, pw in security_issues['very_short'][:10]:
                f.write(f"  - {domain} ({username})\n")
            if len(security_issues['very_short']) > 10:
                f.write(f"  ... and {len(security_issues['very_short']) - 10} more\n")
        f.write("\n")

        # Common weak passwords
        f.write(f"Common weak passwords: {len(security_issues['common_weak'])}\n")
        if security_issues['common_weak']:
            for domain, username, pw in security_issues['common_weak'][:10]:
                f.write(f"  - {domain} ({username}): {pw}\n")
            if len(security_issues['common_weak']) > 10:
                f.write(f"  ... and {len(security_issues['common_weak']) - 10} more\n")
        f.write("\n")

        # Duplicates
        f.write(f"Duplicate entries (same site + username + password): {len(security_issues['duplicates'])}\n")
        if security_issues['duplicates']:
            for dup in security_issues['duplicates'][:10]:
                f.write(f"  - {dup['domain']} ({dup['username']}): {dup['count']} copies\n")
            if len(security_issues['duplicates']) > 10:
                f.write(f"  ... and {len(security_issues['duplicates']) - 10} more\n")
        f.write("\n")

    logger.log(f"\nWrote statistics to {stats_file}")

    # Print summary to console
    logger.log("\nSecurity Summary:")
    logger.log(f"  Reused passwords:        {len(reused_passwords)}")
    logger.log(f"  Password = username:     {len(security_issues['password_equals_username'])}")
    logger.log(f"  Very short (<6):         {len(security_issues['very_short'])}")
    logger.log(f"  Common weak passwords:   {len(security_issues['common_weak'])}")
    logger.log(f"  Duplicate entries:       {len(security_issues['duplicates'])}")


def load_filters(filter_file: str) -> list[str]:
    """Load filter patterns from file."""
    if not os.path.exists(filter_file):
        return []

    with open(filter_file, 'r', encoding='utf-8') as f:
        filters = [line.strip().lower() for line in f if line.strip()]

    return filters


def matches_filter(row: dict, filters: list[str]) -> bool:
    """Check if a row matches any filter pattern."""
    url = row.get('url', '').lower()
    username = row.get('username', '').lower()

    for pattern in filters:
        if pattern in url or pattern in username:
            return True
    return False


def process_passwords(input_file: str, output_dir: str, timeout: int = 10, threads: int = None, filter_file: str = None):
    """Process the password CSV and categorize entries."""

    # Create output directory
    os.makedirs(output_dir, exist_ok=True)

    # Setup logger
    log_file = os.path.join(output_dir, 'log.txt')
    logger = Logger(log_file)

    # Load filters
    filters = load_filters(filter_file) if filter_file else []
    if filters:
        logger.log(f"Loaded {len(filters)} filter patterns")

    # Read input file
    with open(input_file, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        fieldnames = reader.fieldnames
        rows = list(reader)

    if not fieldnames:
        print("Error: Could not read CSV headers")
        sys.exit(1)

    filtered_passwords = []
    local_passwords = []
    special_passwords = []
    remote_passwords = []

    # First pass: filter, then separate local, special, and remote
    for row in rows:
        url = row.get('url', '')

        # Check filters first
        if filters and matches_filter(row, filters):
            filtered_passwords.append(row)
        elif is_local_address(url):
            local_passwords.append(row)
        elif is_special_url(url):
            special_passwords.append(row)
        else:
            remote_passwords.append(row)

    if filters:
        logger.log(f"Found {len(filtered_passwords)} filtered passwords")
    logger.log(f"Found {len(local_passwords)} local passwords")
    logger.log(f"Found {len(special_passwords)} special URL passwords")
    logger.log(f"Found {len(remote_passwords)} remote passwords to check")

    # Second pass: check reachability of remote URLs
    # First, collect unique domains and a sample URL for each
    domain_to_url: dict[str, str] = {}
    malformed_passwords = []

    for row in remote_passwords:
        url = row.get('url', '')
        domain = extract_domain(url)
        if domain is None:
            malformed_passwords.append(row)
        elif domain not in domain_to_url:
            domain_to_url[domain] = url

    num_threads = threads or os.cpu_count() * 4
    logger.log(f"Checking {len(domain_to_url)} unique domains (using {num_threads} threads)...")

    # Check domains in parallel
    domain_reachability: dict[str, bool] = {}
    domain_redirect: dict[str, str] = {}  # Maps dead subdomain -> reachable base domain
    total_domains = len(domain_to_url)
    progress = {'count': 0}

    def check_domain(domain_url_pair):
        domain, url = domain_url_pair
        is_reachable = is_url_reachable(url, timeout)
        redirect_domain = None

        if is_reachable:
            # Check if reachable domain redirects to a different domain
            parsed = urlparse(url)
            test_url = f"{parsed.scheme}://{domain}/"
            final_domain = get_final_redirect_domain(test_url, timeout)
            if final_domain:
                # Get base domain of redirect target
                final_base = get_base_domain(final_domain) or final_domain
                # Get base domain of original
                original_base = get_base_domain(domain) or domain
                # If redirects to a different base domain, mark as redirect
                if final_base != original_base and final_base != domain:
                    redirect_domain = final_base
        else:
            # If dead, try base domain as fallback
            base_domain = get_base_domain(domain)
            if base_domain and base_domain != domain:
                # Build a test URL for the base domain
                parsed = urlparse(url)
                fallback_url = f"{parsed.scheme}://{base_domain}/"
                if is_url_reachable(fallback_url, timeout):
                    # Check if base domain redirects to a different domain
                    final_domain = get_final_redirect_domain(fallback_url, timeout)
                    if final_domain and final_domain != base_domain:
                        # Extract just the main domain from redirect target
                        # e.g., if redirects to www.otto.de, use otto.de
                        redirect_base = get_base_domain(final_domain)
                        redirect_domain = redirect_base if redirect_base else final_domain
                    else:
                        redirect_domain = base_domain

        return domain, is_reachable, redirect_domain

    with ThreadPoolExecutor(max_workers=num_threads) as executor:
        futures = {executor.submit(check_domain, item): item for item in domain_to_url.items()}

        for future in as_completed(futures):
            domain, is_reachable, redirect_domain = future.result()
            domain_reachability[domain] = is_reachable

            progress['count'] += 1
            if redirect_domain:
                if is_reachable:
                    status = f"reachable -> redirects to {redirect_domain}"
                else:
                    status = f"dead -> migrated to {redirect_domain}"
                domain_redirect[domain] = redirect_domain
            elif is_reachable:
                status = "reachable"
            else:
                status = "dead"
            logger.log(f"[{progress['count']}/{total_domains}] {domain}: {status}")

    # Now categorize passwords based on domain reachability
    reachable_passwords = []
    migrated_passwords = []
    dead_passwords = list(malformed_passwords)  # Start with malformed URLs

    if domain_redirect:
        logger.log(f"\nMigrated {len(domain_redirect)} domains to new destinations")

    for row in remote_passwords:
        url = row.get('url', '')
        domain = extract_domain(url)
        if domain is None:
            continue  # Already added to dead_passwords

        if domain in domain_redirect:
            # Rewrite URL to use new domain (for both reachable redirects and dead->migrated)
            new_domain = domain_redirect[domain]
            parsed = urlparse(url)
            original_domain = parsed.hostname
            # Replace the old domain with the new domain
            new_url = url.replace(f"://{original_domain}", f"://{new_domain}", 1)
            row_copy = row.copy()
            row_copy['url'] = new_url
            # Update name to indicate migration with new domain
            row_copy['name'] = f"(M) {new_domain}"
            # Add migration info to note column
            existing_note = row_copy.get('note', '') or ''
            migration_note = f"Migrated from {original_domain}"
            row_copy['note'] = f"{existing_note}; {migration_note}" if existing_note else migration_note
            migrated_passwords.append(row_copy)
        elif domain_reachability.get(domain, False):
            reachable_passwords.append(row)
        else:
            dead_passwords.append(row)

    # Deduplicate passwords (same domain + username + password)
    def deduplicate(passwords: list) -> tuple[list, list]:
        """Remove duplicates, return (unique, duplicates)."""
        seen = set()
        unique = []
        duplicates = []

        for row in passwords:
            url = row.get('url', '')
            domain = extract_domain(url) or url
            username = row.get('username', '')
            password = row.get('password', '')
            key = f"{domain}|{username}|{password}"

            if key in seen:
                duplicates.append(row)
            else:
                seen.add(key)
                unique.append(row)

        return unique, duplicates

    # Deduplicate reachable and migrated passwords
    reachable_passwords, reachable_dupes = deduplicate(reachable_passwords)
    migrated_passwords, migrated_dupes = deduplicate(migrated_passwords)
    duplicate_passwords = reachable_dupes + migrated_dupes

    if duplicate_passwords:
        logger.log(f"Found {len(duplicate_passwords)} duplicate entries")

    # Write output files
    def write_csv(filename: str, data: list):
        filepath = os.path.join(output_dir, filename)
        with open(filepath, 'w', encoding='utf-8', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(data)
        logger.log(f"Wrote {len(data)} entries to {filepath}")

    if filters:
        write_csv('filtered.csv', filtered_passwords)
    write_csv('local_pws.csv', local_passwords)
    write_csv('special_urls.csv', special_passwords)
    write_csv('migrated_pws.csv', migrated_passwords)
    write_csv('dead_urls.csv', dead_passwords)
    write_csv('duplicates.csv', duplicate_passwords)
    write_csv('pws.csv', reachable_passwords)

    # Write dead domains to a text file for reuse as filter
    dead_domains = set()
    for row in dead_passwords:
        url = row.get('url', '')
        domain = extract_domain(url)
        if domain:
            # Get base domain for filtering
            base = get_base_domain(domain) or domain
            dead_domains.add(base)

    dead_domains_file = os.path.join(output_dir, 'deadurls.txt')
    with open(dead_domains_file, 'w', encoding='utf-8') as f:
        for domain in sorted(dead_domains):
            f.write(domain + '\n')
    logger.log(f"Wrote {len(dead_domains)} dead domains to {dead_domains_file}")

    logger.log("\nSummary:")
    if filters:
        logger.log(f"  Filtered:            {len(filtered_passwords)}")
    logger.log(f"  Local passwords:     {len(local_passwords)}")
    logger.log(f"  Special URLs:        {len(special_passwords)}")
    logger.log(f"  Migrated:            {len(migrated_passwords)}")
    logger.log(f"  Dead URLs:           {len(dead_passwords)}")
    logger.log(f"  Duplicates:          {len(duplicate_passwords)}")
    logger.log(f"  Valid passwords:     {len(reachable_passwords)}")
    logger.log(f"  Domains checked:     {len(domain_reachability)}")

    # Generate statistics from valid and migrated passwords only
    analyzed_passwords = reachable_passwords + migrated_passwords
    generate_statistics(analyzed_passwords, output_dir, logger)


def main():
    parser = argparse.ArgumentParser(
        description='Categorize passwords from CSV by local/remote and URL reachability'
    )
    parser.add_argument('input_file', help='Input CSV file with passwords')
    parser.add_argument(
        '-o', '--output',
        default='output',
        help='Output directory (default: output)'
    )
    parser.add_argument(
        '-t', '--timeout',
        type=int,
        default=10,
        help='HTTP request timeout in seconds (default: 10)'
    )
    parser.add_argument(
        '-w', '--workers',
        type=int,
        default=None,
        help='Number of threads for parallel requests (default: CPU count * 4)'
    )
    parser.add_argument(
        '-f', '--filter',
        default='filter.txt',
        help='Filter file with patterns to exclude (default: filter.txt)'
    )

    args = parser.parse_args()

    if not os.path.exists(args.input_file):
        print(f"Error: Input file '{args.input_file}' not found")
        sys.exit(1)

    process_passwords(args.input_file, args.output, args.timeout, args.workers, args.filter)


if __name__ == '__main__':
    main()
