#!/usr/bin/env python3
"""
NetPaste Python Utility

A Python client for communicating with NetPaste.ps1 running on Windows.
Supports clipboard paste and file explorer functionality.
"""

import argparse
import socket
import subprocess
import sys
import re
import time
import os
import base64
import hashlib
import hmac
import secrets
import json
import asyncio
import ipaddress
import pwd
import stat
import tempfile
from html.parser import HTMLParser
import importlib.util
from pathlib import Path
from typing import Literal, Optional

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.backends import default_backend
    ENCRYPTION_AVAILABLE = True
except ImportError:
    ENCRYPTION_AVAILABLE = False

DEFAULT_PORT = 9999
# Per-address connect timeout, and how many candidate addresses connect_to_server()
# tries: a dead address should cost little, and the whole attempt stay bounded, before
# the user is told that nothing answered
CONNECT_TIMEOUT = 3
MAX_CANDIDATES = 5
# Whole handshake (DH exchange plus auth) per address: a host that accepts the connection
# but is not a NetPaste server answering us must not hold things up
HANDSHAKE_TIMEOUT = 5
# Sending the message once authenticated
SEND_TIMEOUT = 10
# Waiting for a person at the desktop to type text or pick a file (get_text / get_file)
USER_INPUT_TIMEOUT = 600
# Largest line accepted from the server: handshake messages, and the encrypted response
# to get_text / get_file (a file arrives base64-encoded inside it)
LINE_LIMIT = 64 * 1024
RESPONSE_LIMIT = 256 * 1024 * 1024
# Pairing storage: this client's id plus one secret per paired server, keyed by server_id.
# Format: {"client_id": "...", "servers": {"<server_id>": {"secret": hex, "paired": iso, "ip": "..."}}}
PAIRINGS_FILE_PATH = Path.home() / '.config' / 'netpaste' / 'pairings.json'
# The server address that answered last; see remember_server()
LAST_SERVER_FILE_PATH = Path.home() / '.config' / 'netpaste' / 'last_server.json'
# Pre-v2 single shared secret; no longer used, removed by --clear-secret
LEGACY_SECRET_FILE_PATH = Path.home() / '.config' / 'netpaste' / 'secret.key'
PROTOCOL_VERSION = 2
ID_PATTERN = re.compile(r'^[A-Za-z0-9._-]{1,64}$')

# Diffie-Hellman parameters (RFC 3526 - 2048-bit MODP Group)
DH_P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
DH_G = 2

# Global verbose flag
VERBOSE = False

def log(message, force=False):
    """Print message to stderr only if verbose mode or force is True (stdout carries
    --get-text / --get-file output and the MCP stdio stream)"""
    if VERBOSE or force:
        print(message, file=sys.stderr)

class NetPasteError(Exception):
    """Handshake, pairing or authentication failure with a user-facing message"""

# C0 and C1 control characters, DEL included
CONTROL_CHARS = re.compile(r'[\x00-\x1f\x7f-\x9f]')

def printable(text, keep=''):
    """text without control characters (escape sequences start with one), except those
    in keep: for text from a peer that is shown in a terminal"""
    return CONTROL_CHARS.sub(lambda m: m.group() if m.group() in keep else '', str(text))

def new_client_id():
    """Readable, unique id for this client: sanitized hostname plus random suffix"""
    host = re.sub(r'[^A-Za-z0-9.-]', '-', socket.gethostname())[:40] or 'client'
    return f"{host}-{secrets.token_hex(3)}"

def save_pairings(pairings):
    """Write pairings with owner-only permissions (directory 0700, file 0600)"""
    config_dir = PAIRINGS_FILE_PATH.parent
    config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(config_dir, 0o700)
    # A temp file of its own (mkstemp: 0600, unique name), so the secret is never readable
    # by others and two clients saving at once do not trip over each other; then swap it in
    fd, tmp_path = tempfile.mkstemp(dir=config_dir, prefix='.pairings-', suffix='.tmp')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(pairings, f, indent=2)
        os.replace(tmp_path, PAIRINGS_FILE_PATH)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

def load_pairings():
    """Load pairings, creating a client id on first use. Raises NetPasteError when the
    file cannot be read or is not a pairings file."""
    try:
        pairings = json.loads(PAIRINGS_FILE_PATH.read_text())
    except FileNotFoundError:
        pairings = {}
    except (OSError, ValueError) as e:
        raise NetPasteError(f"Cannot read {PAIRINGS_FILE_PATH} ({e}). Fix or remove it "
                            "(netpaste.py --clear-secret), then pair again: nppair -i <address>")
    if not isinstance(pairings, dict):
        raise NetPasteError(f"{PAIRINGS_FILE_PATH} is not a NetPaste pairings file. Fix or remove it "
                            "(netpaste.py --clear-secret), then pair again: nppair -i <address>")
    if not isinstance(pairings.get('servers'), dict):
        pairings['servers'] = {}
    if not ID_PATTERN.match(str(pairings.get('client_id', ''))):
        pairings['client_id'] = new_client_id()
        save_pairings(pairings)
    return pairings

def clear_secret():
    """Clear all stored server pairings (and the pre-v2 shared secret, if present)"""
    cleared = False
    for path in (PAIRINGS_FILE_PATH, LEGACY_SECRET_FILE_PATH):
        if path.exists():
            path.unlink()
            print(f"Removed {path}")
            cleared = True
    if not cleared:
        print(f"No pairings found at {PAIRINGS_FILE_PATH}")
    return cleared

# --- Handshake key derivation (protocol v2) ---
# Must match server/NetPaste-Windows.ps1 byte for byte.
#   transcript = UTF8("netpaste-v2\n" + client_id + "\n" + server_id + "\n"
#                     + client_public_str + "\n" + server_public_str + "\n") || dh_key
#   pairing code   = (first 4 bytes of SHA256(b"netpaste-sas" || transcript), big-endian) mod 10^6
#   pairing secret = HMAC-SHA256(key = dh_key, b"netpaste-pair" || transcript)
#   session key    = HMAC-SHA256(key = pairing secret, b"netpaste-session" || transcript)
# dh_key is SHA256 of the 256-byte big-endian DH shared value; public keys are the
# exact decimal strings sent on the wire.

def handshake_transcript(client_id, server_id, client_public_str, server_public_str, dh_key):
    header = f"netpaste-v2\n{client_id}\n{server_id}\n{client_public_str}\n{server_public_str}\n"
    return header.encode('utf-8') + dh_key

def pairing_code(transcript):
    digest = hashlib.sha256(b"netpaste-sas" + transcript).digest()
    return f"{int.from_bytes(digest[:4], 'big') % 1000000:06d}"

def pairing_secret(dh_key, transcript):
    return hmac.new(dh_key, b"netpaste-pair" + transcript, hashlib.sha256).digest()

def session_key(secret, transcript):
    return hmac.new(secret, b"netpaste-session" + transcript, hashlib.sha256).digest()

def recv_line(sock, limit=LINE_LIMIT, timeout=None):
    """Read one newline-terminated message from the socket, within timeout seconds in all
    (default: the socket's timeout), and no more than limit bytes. Reads stop at the
    first newline: anything after it stays in the socket for the next call. A peer that
    closes first gives what it sent; one that is too slow raises socket.timeout."""
    original_timeout = sock.gettimeout()
    budget = timeout if timeout is not None else (original_timeout or SEND_TIMEOUT)
    deadline = time.monotonic() + budget
    data = bytearray()
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("timed out")
            sock.settimeout(remaining)
            # Peek first, then take only up to the newline
            chunk = sock.recv(65536, socket.MSG_PEEK)
            if not chunk:
                break
            newline = chunk.find(b'\n')
            data += sock.recv(newline + 1 if newline >= 0 else len(chunk))
            if len(data) > limit + 1:
                raise NetPasteError("Message from server too large")
            if newline >= 0:
                break
    finally:
        sock.settimeout(original_timeout)
    try:
        return data.split(b'\n', 1)[0].decode('utf-8').strip()
    except UnicodeDecodeError:
        raise NetPasteError("Message from server is not valid UTF-8")

def derive_key(password):
    """Derive a 32-byte AES key from password using SHA-256"""
    return hashlib.sha256(password.encode('utf-8')).digest()

def encrypt_data(data, key):
    """Encrypt data using AES-256-CBC"""
    if not ENCRYPTION_AVAILABLE:
        raise ImportError("cryptography library not available. Install with: pip install cryptography")
    
    # Generate a random 16-byte IV
    iv = os.urandom(16)
    
    # Create cipher
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    
    # Pad data to AES block size
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(data.encode('utf-8'))
    padded_data += padder.finalize()
    
    # Encrypt
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    
    # Return base64-encoded IV + ciphertext with prefix
    encrypted_payload = base64.b64encode(iv + ciphertext).decode('ascii')
    return f"NETPASTE_ENCRYPTED:{encrypted_payload}"

def decrypt_data(encrypted_data, key):
    """Decrypt data using AES-256-CBC"""
    if not ENCRYPTION_AVAILABLE:
        raise ImportError("cryptography library not available. Install with: pip install cryptography")
    
    # Remove prefix and decode base64
    if not encrypted_data.startswith("NETPASTE_ENCRYPTED:"):
        raise ValueError("Invalid encrypted data format")
    
    payload = encrypted_data[19:]  # Remove "NETPASTE_ENCRYPTED:" prefix
    data = base64.b64decode(payload)
    
    # Extract IV and ciphertext
    iv = data[:16]
    ciphertext = data[16:]
    
    # Create cipher
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    
    # Decrypt
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()
    
    # Unpad
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_data) + unpadder.finalize()
    
    return plaintext.decode('utf-8')

def generate_dh_keypair():
    """Generate Diffie-Hellman key pair"""
    private_key = secrets.randbelow(DH_P - 1) + 1
    public_key = pow(DH_G, private_key, DH_P)
    
    # Verify key generation is correct
    if public_key <= 1 or public_key >= DH_P:
        raise ValueError("Invalid public key generated")
    
    log("Generated valid DH keypair")
    
    return private_key, public_key

def compute_dh_shared_secret(their_public_key, my_private_key):
    """Compute shared secret from DH exchange"""
    # Verify inputs are within valid range
    if their_public_key <= 1 or their_public_key >= DH_P - 1:
        raise ValueError("Invalid public key received")
    
    shared_secret = pow(their_public_key, my_private_key, DH_P)
    
    # Verify shared secret is within expected range
    if shared_secret >= DH_P:
        raise ValueError("Invalid shared secret computed")
    
    # Convert BigInteger to bytes properly (big-endian, fixed-width)
    # Calculate the number of bytes needed for this prime size (2048 bits = 256 bytes)
    byte_length = (DH_P.bit_length() + 7) // 8
    secret_bytes = shared_secret.to_bytes(byte_length, byteorder='big')
    
    # Hash the raw bytes, not the string representation
    hash_bytes = hashlib.sha256(secret_bytes).digest()
    
    log(f"DH exchange completed successfully")
    
    return hash_bytes

def time_left(deadline):
    """Seconds until a time.monotonic() deadline (None: no deadline, use the socket's)"""
    return None if deadline is None else max(0.001, deadline - time.monotonic())

def perform_dh_exchange(sock, client_id, pair=False, deadline=None):
    """Perform Diffie-Hellman key exchange with server; returns handshake state.

    When pairing, the client first sends only a hash of its public key and reveals the key
    in the pair_request after the server has sent its own. Neither side can then choose its
    key after seeing the other's, so a man-in-the-middle cannot search for keys that make
    the two pairing codes match.
    """
    log("Starting Diffie-Hellman key exchange...")
    
    # Generate our key pair
    my_private, my_public = generate_dh_keypair()
    my_public_str = str(my_public)
    
    # Send handshake initiation - use string to avoid JSON precision loss
    handshake_msg = {
        "type": "dh_handshake",
        "v": PROTOCOL_VERSION,
        "client_id": client_id,
    }
    if pair:
        handshake_msg["pair"] = True
        handshake_msg["commit"] = hashlib.sha256(my_public_str.encode('utf-8')).hexdigest()
    else:
        handshake_msg["public_key_str"] = my_public_str
    sock.sendall((json.dumps(handshake_msg) + "\n").encode('utf-8'))
    log("Sent DH handshake to server")
    
    # Receive server's public key
    # Nothing from the server is authenticated yet: anything shown from it is stripped of
    # control characters, so it cannot send escape sequences to the terminal
    line = recv_line(sock, timeout=time_left(deadline))
    try:
        server_msg = json.loads(line)
    except ValueError:
        raise NetPasteError("No NetPaste handshake response" if not line else "Invalid DH handshake response")
    if not isinstance(server_msg, dict):
        raise NetPasteError("Invalid DH handshake response")
    if server_msg.get("type") == "error":
        raise NetPasteError(f"Server refused handshake: {printable(server_msg.get('message'))}")
    if server_msg.get("type") != "dh_response":
        raise NetPasteError("Invalid DH handshake response")
    if server_msg.get("v") != PROTOCOL_VERSION:
        raise NetPasteError("Server uses an older NetPaste protocol; update NetPaste-Windows.ps1")
    
    server_id = str(server_msg.get("server_id", ""))
    if not ID_PATTERN.match(server_id):
        raise NetPasteError("Invalid server_id in DH handshake response")
    
    server_public_str = server_msg.get("public_key_str")
    if not isinstance(server_public_str, str) or not re.fullmatch(r'[1-9][0-9]{0,700}', server_public_str):
        raise NetPasteError("Malformed server public key")
    server_public = int(server_public_str)
    if not 1 < server_public < DH_P - 1:
        raise NetPasteError("Invalid server public key")
    
    if pair:
        reveal = {"type": "pair_request", "public_key_str": my_public_str}
        sock.sendall((json.dumps(reveal) + "\n").encode('utf-8'))
    
    dh_key = compute_dh_shared_secret(server_public, my_private)
    log(f"DH exchange with server {server_id} complete (server has pairing: {server_msg.get('paired')})")
    
    return {
        "server_id": server_id,
        "server_paired": server_msg.get("paired") is True,
        "dh_key": dh_key,
        "transcript": handshake_transcript(client_id, server_id, my_public_str, server_public_str, dh_key),
    }

def open_session(sock, pairings=None, deadline=None):
    """DH key exchange plus proof of the paired secret; returns the session key.

    The secret itself never crosses the wire: both ends mix it into the session key, so a
    man-in-the-middle without it cannot derive the key that either side uses. Until this
    returns, the server is not authenticated and nothing but the handshake is sent.
    """
    if pairings is None:
        pairings = load_pairings()
    handshake = perform_dh_exchange(sock, pairings['client_id'], deadline=deadline)
    server_id = handshake['server_id']

    entry = pairings['servers'].get(server_id)
    if not entry:
        raise NetPasteError(f"Not paired with server {server_id}. Pair once from a terminal: nppair -i <address>")
    if not handshake['server_paired']:
        raise NetPasteError(f"Server {server_id} has no pairing for this client (cleared on the server?). "
                            "Pair again from a terminal: nppair -i <address>")
    try:
        secret = bytes.fromhex(entry['secret'])
    except (TypeError, ValueError, KeyError):
        raise NetPasteError(f"The stored pairing for server {server_id} in {PAIRINGS_FILE_PATH} is damaged. "
                            "Pair again from a terminal: nppair -i <address>")

    key = session_key(secret, handshake['transcript'])
    sock.sendall(encrypt_data(json.dumps({"type": "auth"}), key).encode('utf-8') + b'\n')

    response = recv_line(sock, timeout=time_left(deadline))
    if response.startswith("NETPASTE_ENCRYPTED:"):
        try:
            auth_response = json.loads(decrypt_data(response, key))
        except Exception:
            auth_response = {}
        if (isinstance(auth_response, dict) and auth_response.get("type") == "auth_response"
                and auth_response.get("status") == "accepted"):
            log("Authentication successful")
            return key
        raise NetPasteError("Could not verify the server's response (secret mismatch or man-in-the-middle)")

    try:
        message = json.loads(response).get('message', 'no reason given')
    except Exception:
        message = 'no response'
    raise NetPasteError(f"Authentication rejected: {printable(message)}")

def pair_with_server(ip=None, port=DEFAULT_PORT):
    """Pair with a server after both ends confirm a short code derived from the DH exchange.

    Needs the server's address given explicitly: the addresses found automatically come
    from logs and connections that others may influence, and pairing with the wrong host
    would hand it a pairing this client trusts."""
    if not ip:
        print("Pairing needs the desktop's address: nppair -i <address> (netpaste.py --pair -i <address>), "
              "or set NETPASTE_IP. It is not detected automatically for pairing.", file=sys.stderr)
        return False
    if not ENCRYPTION_AVAILABLE:
        print("Error: cryptography library not available. Install with: pip install cryptography", file=sys.stderr)
        return False
    try:
        pairings = load_pairings()
    except NetPasteError as e:
        print(f"Pairing failed: {e}", file=sys.stderr)
        return False
    try:
        # Separate handles: /dev/tty is not seekable, so text mode 'r+' fails
        tty_in = open('/dev/tty', 'r')
        tty = open('/dev/tty', 'w')
    except OSError as e:
        print(f"Pairing needs an interactive terminal to confirm the pairing code ({e})", file=sys.stderr)
        return False

    try:
        sock, ip = connect_to_server(ip, port)
        with tty_in, tty, sock:
            sock.settimeout(SEND_TIMEOUT)
            
            handshake = perform_dh_exchange(sock, pairings['client_id'], pair=True)
            code = pairing_code(handshake['transcript'])
            
            tty.write(f"\nPairing client '{pairings['client_id']}' with server {handshake['server_id']} at {ip}.\n"
                      f"A dialog on the server shows a pairing code. This terminal shows:\n\n"
                      f"        {code[:3]} {code[3:]}\n\n"
                      f"If the codes differ, someone may be intercepting the connection: answer n and\n"
                      f"reject it on the server too.\n"
                      f"Do the codes match? [y/N] ")
            tty.flush()
            if tty_in.readline().strip().lower() not in ('y', 'yes'):
                print("Pairing cancelled", file=sys.stderr)
                return False
            
            print("Waiting for approval on the server...", file=sys.stderr)
            sock.settimeout(180)
            response = recv_line(sock)
            
            secret = pairing_secret(handshake['dh_key'], handshake['transcript'])
            key = session_key(secret, handshake['transcript'])
            if response.startswith("NETPASTE_ENCRYPTED:"):
                try:
                    pair_response = json.loads(decrypt_data(response, key))
                except Exception:
                    pair_response = {}
                if (isinstance(pair_response, dict) and pair_response.get("type") == "pair_response"
                        and pair_response.get("status") == "approved"):
                    # Reload: another client may have saved pairings while this one waited.
                    # The server stored the pairing under the client_id sent above, so keep it
                    current = load_pairings()
                    current['client_id'] = pairings['client_id']
                    current['servers'][handshake['server_id']] = {
                        "secret": secret.hex(),
                        "paired": time.strftime('%Y-%m-%dT%H:%M:%S%z'),
                        "ip": ip,
                    }
                    save_pairings(current)
                    print(f"Paired with server {handshake['server_id']}", file=sys.stderr)
                    return True
                print("Could not verify the server's approval; pairing not saved", file=sys.stderr)
                return False
            print("Pairing rejected on the server", file=sys.stderr)
            return False
    except socket.timeout:
        print(f"Timed out talking to {ip}:{port}", file=sys.stderr)
        return False
    except ConnectionRefusedError:
        print(f"Connection refused by {ip}:{port}. Is NetPaste.ps1 running?", file=sys.stderr)
        return False
    except Exception as e:
        print(f"Pairing failed: {e}", file=sys.stderr)
        return False

def current_username():
    """This process's login name, from the password database ($USER is often unset
    under systemd, cron and some MCP launchers)"""
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return os.environ.get('USER', 'unknown')

def usable_address(text, own):
    """text as a canonical IPv4 address if it may be the desktop, else None. Rejects
    malformed and non-canonical spellings (leading zeros, octal), this machine's own
    addresses, and loopback, unspecified (0.0.0.0), link-local, multicast and reserved
    ones: those would reach this machine, or no single host."""
    try:
        address = ipaddress.IPv4Address(str(text).strip())
    except ValueError:
        return None
    if (address.is_loopback or address.is_unspecified or address.is_link_local
            or address.is_multicast or address.is_reserved):
        return None
    address = str(address)
    return None if address in own else address

# A mosh-server journal line in `journalctl --output short-unix` (the retired
# zellij-client-watch logged the same text as zellij-web):
#   1796779351.035842 host /home/user/.local/bin/mosh-server[1184261]: user nwolff connected from host: 10.200.33.106
def journal_line_pattern(username):
    return re.compile(rf'^(\d+(?:\.\d+)?) \S+ (?:\S*/)?(?:mosh-server|zellij-web)(?:\[\d+\])?: '
                      rf'user {re.escape(username)} connected from host:\s*(\S+)\s*$')

def journal_connections(username):
    """(time, address) of each "user X connected from host: IP" journal line:
    mosh-server writes one per connection (older lines also come from the
    retired zellij-client-watch). Only this user's own processes' lines count
    (_UID), so another user cannot add one even where the journal is readable
    to all."""
    try:
        result = subprocess.run([
            'journalctl',
            f'_UID={os.getuid()}',
            '--grep', f'user {re.escape(username)} connected from host',
            '--output', 'short-unix',
            '--no-pager',
            '--quiet'
        ], capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError) as e:
        log(f"Error running journalctl command: {e}")
        return []
    pattern = journal_line_pattern(username)
    found = []
    for line in result.stdout.splitlines():
        match = pattern.match(line)
        if match:
            try:
                found.append((float(match.group(1)), match.group(2)))
            except ValueError:
                continue
    return found

# A Zellij web server logs each QUIC connection (the Zellij app on Windows), in
# Zellij's log format "LEVEL |module| date [thread] file:line: message":
#   INFO   |zellij_server::web_server| 2026-12-15 11:37:06.817 [quic      ] quic.rs:219: QUIC client connected from 10.200.33.172:52039
QUIC_LINE = re.compile(
    r'^\S+\s+\|[^|\n]*\|\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:\.\d+)? \[[^\]\n]*\] \S+:\d+: '
    r'QUIC client connected from (\d+\.\d+\.\d+\.\d+):\d+\s*$', re.MULTILINE)
LOG_TAIL_BYTES = 4 * 1024 * 1024

def zellij_web_logs():
    """The log files the running Zellij web servers write to, through their
    open file (the log is rotated and the old one deleted under a server that
    keeps writing to it), else Zellij's log directory."""
    paths = []
    try:
        pids = subprocess.run(['pgrep', '-u', str(os.getuid()), '-f', 'zellij web'],
                              capture_output=True, text=True).stdout.split()
    except OSError:
        pids = []
    for pid in pids:
        try:
            fds = os.listdir(f'/proc/{pid}/fd')
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(f'/proc/{pid}/fd/{fd}')
            except OSError:
                continue
            if '/zellij-log/' in target and f'/proc/{pid}/fd/{fd}' not in paths:
                paths.append(f'/proc/{pid}/fd/{fd}')
    if not paths:
        base = f'/tmp/zellij-{os.getuid()}/zellij-log'
        paths = [os.path.join(base, name) for name in ('zellij.log', 'zellij.log.old.0')]
    return paths

def owned_privately(st):
    """True for a file or directory of this user that nobody else can write"""
    return st.st_uid == os.getuid() and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)

def read_log_tail(path):
    """The last LOG_TAIL_BYTES of a Zellij log as text, or None if it cannot be read
    or is not this user's own: /tmp is shared, so another user could otherwise plant
    a log (with any addresses and dates) before Zellij creates its directory"""
    if not path.startswith('/proc/'):
        # Every directory from /tmp/zellij-<uid> down must be ours too, or its owner
        # could swap the file
        directory = os.path.dirname(path)
        try:
            while directory not in ('/tmp', '/'):
                if not owned_privately(os.lstat(directory)):
                    log(f"Skipping {path}: {directory} is not private to this user")
                    return None
                directory = os.path.dirname(directory)
        except OSError:
            return None
    try:
        fd = os.open(path, os.O_RDONLY | (0 if path.startswith('/proc/') else os.O_NOFOLLOW))
    except OSError:
        return None
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or not owned_privately(st):
            log(f"Skipping {path}: not a regular file private to this user")
            return None
        f.seek(max(0, st.st_size - LOG_TAIL_BYTES))
        return f.read().decode('utf-8', 'replace')

def own_addresses():
    try:
        out = subprocess.run(['ip', '-o', 'addr', 'show'], capture_output=True, text=True).stdout
    except OSError:
        return set()
    return set(re.findall(r'\binet\s+(\d+\.\d+\.\d+\.\d+)/', out))

def quic_connections():
    """(time, address) of each QUIC client a Zellij web server logged, but this
    machine's own (a test attach from here is not the desktop)."""
    own = own_addresses()
    found = []
    for path in zellij_web_logs():
        text = read_log_tail(path)
        if text is None:
            continue
        for match in QUIC_LINE.finditer(text):
            address = usable_address(match.group(2), own)
            if not address:
                continue
            try:
                when = time.mktime(time.strptime(match.group(1), '%Y-%m-%d %H:%M:%S'))
            except ValueError:
                continue
            found.append((when, address))
    return found

def web_server_ports():
    """The TCP port the Zellij web server listens on: web_server_port in the
    Zellij config, else Zellij's default."""
    try:
        with open(os.path.expanduser('~/.config/zellij/config.kdl')) as config:
            for line in config:
                match = re.match(r'\s*web_server_port\s+(\d+)', line)
                if match:
                    return int(match.group(1))
    except OSError:
        pass
    return 8082

def browser_connections():
    """(now, address) of each browser attached to the Zellij web server right
    now: a browser holds its TCP connection open while it is attached, so an
    open connection is the newest there can be. The Zellij web server logs no
    line for these, as it does for QUIC. Any host that holds a connection to
    that port open counts (it may not be the desktop): connect_to_server moves
    on to the next candidate when a host does not pass the handshake."""
    try:
        out = subprocess.run(['ss', '-Htn', 'state', 'established',
                              f'sport = :{web_server_ports()}'],
                             capture_output=True, text=True).stdout
    except OSError:
        return []
    own = own_addresses()
    now = time.time()
    found = []
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        address = fields[3].rsplit(':', 1)[0].strip('[]')
        if address.startswith('::ffff:'):
            address = address[len('::ffff:'):]
        address = usable_address(address, own)
        if address:
            found.append((now, address))
    return found

# A `who` line: user, a line/tty column that may be missing, login time, (host)
#   nwolff   sshd         2026-12-21 11:47 (10.200.33.106)
WHO_LINE = re.compile(r'^(\S+)\s.*?(\d{4}-\d{2}-\d{2} \d{2}:\d{2})\s+\((\d+\.\d+\.\d+\.\d+)\)\s*$')

def login_connections(username):
    """(login time, address) of each of the user's current login sessions, from
    `who`. Where who reads systemd-logind (Debian 13 and later) that includes
    SSH sessions without a terminal, such as the desktop's SSHFS mount, which
    reconnects when the desktop changes address even when nothing reconnects
    over mosh or Zellij; with utmp only terminal sessions are listed. Other
    users' sessions are skipped. The hosts are candidates, not necessarily the
    desktop (another box of yours may be logged in too): connect_to_server
    tries them in turn."""
    try:
        out = subprocess.run(['who'], capture_output=True, text=True).stdout
    except OSError:
        return []
    own = own_addresses()
    found = []
    for line in out.splitlines():
        match = WHO_LINE.match(line)
        if not match or match.group(1) != username:
            continue
        address = usable_address(match.group(3), own)
        if not address:
            continue
        try:
            when = time.mktime(time.strptime(match.group(2), '%Y-%m-%d %H:%M'))
        except ValueError:
            continue
        found.append((when, address))
    return found

def last_server_connection():
    """(time, address) of the server that answered last, as remember_server()
    recorded it. Without it, after the desktop moves, the stale newest log
    line would be tried first on every call until something reconnected over
    mosh or Zellij."""
    try:
        with open(LAST_SERVER_FILE_PATH) as f:
            record = json.load(f)
        return [(float(record['when']), str(record['ip']))]
    except (OSError, ValueError, KeyError, TypeError):
        return []

def remember_server(ip):
    """Record the address that just answered, for last_server_connection()"""
    tmp_path = None
    try:
        LAST_SERVER_FILE_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # A temp file of its own, so two clients finishing at once do not collide
        fd, tmp_path = tempfile.mkstemp(dir=LAST_SERVER_FILE_PATH.parent, prefix='.last_server-', suffix='.tmp')
        with os.fdopen(fd, 'w') as f:
            json.dump({'ip': ip, 'when': time.time()}, f)
        os.replace(tmp_path, LAST_SERVER_FILE_PATH)
    except OSError as e:
        log(f"Could not record the server address: {e}")
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

_connections_cache = (0.0, [])

def all_connections():
    """(time, address) of every connection the desktop may have made here:
    mosh (journal), the Zellij app over QUIC and browsers on the Zellij web
    server, the user's current SSH logins, and the server that answered last.
    Cached for two seconds, so a tool call that checks for candidates and then
    connects looks everything up once."""
    global _connections_cache
    cached_at, found = _connections_cache
    now = time.time()
    if now - cached_at < 2:
        return found
    username = current_username()
    found = (journal_connections(username) + quic_connections() + browser_connections()
             + login_connections(username) + last_server_connection())
    _connections_cache = (now, found)
    return found

def candidate_addresses():
    """The desktop's possible addresses, newest connection first, each once. Times
    are clamped to now, so an entry dated in the future cannot stay first forever."""
    own = own_addresses()
    now = time.time()
    newest = {}
    for when, address in all_connections():
        address = usable_address(address, own)
        if not address:
            continue
        when = min(when, now)
        if when > newest.get(address, float('-inf')):
            newest[address] = when
    return [address for address, when in sorted(newest.items(), key=lambda item: -item[1])]

def get_windows_ip():
    """The desktop's most likely address: the first of candidate_addresses(). The
    desktop can move networks without a new connection showing up here, so callers
    that connect should use connect_to_server(), which tries the candidates in turn."""
    candidates = candidate_addresses()
    if not candidates:
        log(f"No mosh, Zellij or SSH connections found for user {current_username()}")
        return None
    log(f"Most recent connection from {candidates[0]}")
    return candidates[0]

def connect_to_server(ip, port, report=None, authenticate=False):
    """A connected socket and the address it reached; with authenticate, also the
    session key, after the DH handshake and authentication have passed.

    With ip None the candidate addresses are tried newest first: the desktop may have
    moved networks since it last connected here, and a candidate may be some other
    host. One is skipped when it cannot be reached (no route, refused, timeout) and,
    with authenticate, when it answers but the handshake or authentication fails or
    takes longer than HANDSHAKE_TIMEOUT. Nothing but the handshake has been sent to a
    host by then, so moving on never repeats an action. With an explicit ip there is
    no fallover. Raises NetPasteError when no address is known or none answers."""
    report = report or (lambda message: print(message, file=sys.stderr))
    explicit = ip is not None
    if explicit:
        candidates = [ip]
    else:
        candidates = candidate_addresses()[:MAX_CANDIDATES]
        if not candidates:
            raise NetPasteError("Could not determine the desktop's address: no mosh, Zellij or SSH "
                                "login found. Set NETPASTE_IP or use -i/--ip")
    pairings = load_pairings() if authenticate else None
    failures = []
    for index, address in enumerate(candidates):
        report(f"Connecting to {address}:{port}...")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(CONNECT_TIMEOUT)
        try:
            sock.connect((address, port))
        except OSError as e:
            sock.close()
            reason = 'timed out' if isinstance(e, socket.timeout) else (e.strerror or str(e))
            failures.append(f"{address}:{port} ({reason})")
            if index + 1 < len(candidates):
                print(f"{address}:{port} unreachable: {reason}; trying {candidates[index + 1]}", file=sys.stderr)
            continue
        if not authenticate:
            return sock, address
        try:
            sock.settimeout(HANDSHAKE_TIMEOUT)
            key = open_session(sock, pairings, deadline=time.monotonic() + HANDSHAKE_TIMEOUT)
            return sock, address, key
        except (NetPasteError, OSError, ValueError) as e:
            sock.close()
            reason = 'handshake timed out' if isinstance(e, socket.timeout) else str(e)
            if explicit:
                raise NetPasteError(f"Secure session with {address}:{port} failed: {reason}")
            failures.append(f"{address}:{port} ({reason})")
            if index + 1 < len(candidates):
                print(f"{address}:{port} did not complete the NetPaste handshake: {reason}; "
                      f"trying {candidates[index + 1]}", file=sys.stderr)
    raise NetPasteError("No NetPaste server answered at " + ", ".join(failures) + ". Is NetPaste.ps1 running?")

def send_to_netpaste(data, ip=None, port=DEFAULT_PORT):
    """Send one message to NetPaste.ps1, once a server has authenticated; no response"""
    if not ENCRYPTION_AVAILABLE:
        print("Warning: cryptography library not available", file=sys.stderr)
        print("Install with: pip install cryptography", file=sys.stderr)
        return False
    log(f"Original data to encrypt: '{data[:100]}{'...' if len(data) > 100 else ''}'")
    try:
        sock, ip, key = connect_to_server(ip, port, authenticate=True)
    except NetPasteError as e:
        print(e, file=sys.stderr)
        return False

    try:
        with sock:
            sock.settimeout(SEND_TIMEOUT)
            encrypted_data = encrypt_data(data, key)
            log(f"Sending payload: '{encrypted_data[:100]}{'...' if len(encrypted_data) > 100 else ''}'")
            # One newline-terminated line per message
            sock.sendall(encrypted_data.encode('utf-8') + b'\n')

            # Give the server a moment to process
            time.sleep(0.5)

        print(f"Data sent successfully to {ip}:{port}", file=sys.stderr)
        remember_server(ip)
        return True

    except socket.timeout:
        print(f"Connection to {ip}:{port} timed out", file=sys.stderr)
        return False
    except OSError as e:
        print(f"Error sending data to {ip}:{port}: {e}", file=sys.stderr)
        return False

def send_to_netpaste_with_response(data, ip=None, port=DEFAULT_PORT, timeout=USER_INPUT_TIMEOUT):
    """Send one message to NetPaste.ps1, once a server has authenticated, and wait up to
    timeout seconds for its one-line response (get_text / get_file: a person answers it)"""
    if not ENCRYPTION_AVAILABLE:
        print("Error: cryptography library not available", file=sys.stderr)
        print("Install with: pip install cryptography", file=sys.stderr)
        return None
    try:
        sock, ip, key = connect_to_server(ip, port, report=log, authenticate=True)
    except NetPasteError as e:
        print(e, file=sys.stderr)
        return None

    try:
        with sock:
            sock.settimeout(SEND_TIMEOUT)
            encrypted_data = encrypt_data(data, key)
            log(f"Sending payload: '{encrypted_data[:100]}{'...' if len(encrypted_data) > 100 else ''}'")
            sock.sendall(encrypted_data.encode('utf-8') + b'\n')

            # Only now, with the server authenticated, wait as long as a person may take
            log("Waiting for response from server...")
            response_str = recv_line(sock, limit=RESPONSE_LIMIT, timeout=timeout)

        if not response_str:
            print("No response received from server", file=sys.stderr)
            return None
        if not response_str.startswith("NETPASTE_ENCRYPTED:"):
            print("Invalid response format from server", file=sys.stderr)
            return None
        try:
            response_json = json.loads(decrypt_data(response_str, key))
        except Exception:
            print("Could not decrypt the server's response", file=sys.stderr)
            return None
        if not isinstance(response_json, dict):
            print("Invalid response format from server", file=sys.stderr)
            return None
        log(f"Received response: {response_json.get('type', 'unknown')}")
        remember_server(ip)
        return response_json

    except socket.timeout:
        print(f"No response from {ip}:{port} within {timeout} seconds", file=sys.stderr)
        return None
    except (OSError, NetPasteError) as e:
        print(f"Error communicating with server: {e}", file=sys.stderr)
        return None

def running_in_wsl():
    """True when this client runs inside WSL on the Windows machine itself"""
    if os.environ.get('WSL_DISTRO_NAME'):
        return True
    try:
        with open('/proc/sys/kernel/osrelease') as f:
            return 'microsoft' in f.read().lower()
    except OSError:
        return False

def path_message(msg_type, path):
    """Build a path-carrying message (explorer / open_file / vscode).

    The path is always sent as a Unix path; the server maps it onto the SSHFS
    drive that mounts this box. Inside WSL the client also sends the
    `wslpath -w` form (C:\\... for /mnt/c paths, \\\\wsl.localhost\\<distro>\\...
    otherwise). The server uses windows_path only when the connection comes from
    its own machine, so a WSL client talking to a different Windows box falls
    back to normal SSHFS translation.
    """
    abs_path = os.path.abspath(os.path.expanduser(path)) if path else os.getcwd()
    message = {"type": msg_type, "path": abs_path}
    if running_in_wsl():
        try:
            result = subprocess.run(['wslpath', '-w', abs_path],
                                    capture_output=True, text=True, check=True)
            if result.stdout.strip():
                message["windows_path"] = result.stdout.strip()
        except (OSError, subprocess.CalledProcessError) as e:
            log(f"wslpath failed for {abs_path}: {e}")
    return json.dumps(message)

# Clipboard formats. 'plain' puts only text on the clipboard. The others also put an
# HTML copy there, which apps that take rich text (Slack, Gmail, Google Docs, Word,
# Outlook) paste with its formatting; everything else still gets the plain text.
# The plain text is the source as given, except for 'html', where it is the page's text.
CLIPBOARD_FORMATS = ('plain', 'markdown', 'slack', 'html')
# Inline styles, because pasting keeps styles on elements but not <style> sheets, and
# Google Docs and Gmail show <code> in the body font without one
CODE_STYLE = 'font-family:Consolas,Menlo,monospace'
QUOTE_STYLE = 'border-left:3px solid #ccc;margin:0 0 0 4px;padding-left:10px;color:#555'

class FormatError(ValueError):
    """Text that cannot be converted to the requested clipboard format"""

# What a file is taken to be written in when it is sent without a format (npf,
# send_file_to_clipboard). Only the extension is looked at, so a .md file written in
# Slack markup still needs format 'slack'
FORMAT_BY_EXTENSION = {'.md': 'markdown', '.markdown': 'markdown', '.html': 'html', '.htm': 'html'}

def format_for_filename(name):
    """(format, note) for a file sent without a format, from its extension. Markdown
    falls back to plain, with a note saying so, when markdown-it-py is not installed:
    a guessed format should not turn a send that used to work into an error."""
    fmt = FORMAT_BY_EXTENSION.get(os.path.splitext(name)[1].lower(), 'plain')
    if fmt == 'markdown' and importlib.util.find_spec('markdown_it') is None:
        return 'plain', (f"{name}: sent as plain text; formatted markdown needs markdown-it-py "
                         "(sudo apt install python3-markdown-it)")
    return fmt, None

def style_html(fragment):
    """Add the inline styles above to code, code blocks and quotes"""
    fragment = re.sub(r'<code(?=[ >])', f'<code style="{CODE_STYLE}"', fragment)
    fragment = re.sub(r'<pre(?=[ >])', f'<pre style="{CODE_STYLE}"', fragment)
    return re.sub(r'<blockquote(?=[ >])', f'<blockquote style="{QUOTE_STYLE}"', fragment)

def markdown_to_html(text):
    """CommonMark plus GitHub-style tables and ~~strikethrough~~"""
    try:
        from markdown_it import MarkdownIt
    except ImportError:
        raise FormatError("markdown needs markdown-it-py: sudo apt install python3-markdown-it, "
                          "or pip install markdown-it-py")
    # html=False: raw HTML in the source is shown as text, not passed to the clipboard
    renderer = MarkdownIt('commonmark', {'html': False}).enable(['table', 'strikethrough'])
    return style_html(task_items(renderer.render(text)))

# A GitHub-style task list item, "- [ ] todo" or "- [x] done", as markdown-it renders it
# (the text may sit in a <p> in a loose list)
TASK_ITEM = re.compile(r'<li>(\s*<p>)?\[([ xX])\] ')

def task_items(html):
    """Show task list items with a box character instead of a bullet. Characters, not
    <input type=checkbox>: Gmail, Slack and Docs drop form controls when pasting"""
    def box(m):
        # Ballot box, and ballot box with X. Not U+2611 (box with check): desktop Gmail
        # draws it as a green emoji, U+FE0E or not. Not U+1F5F9 (box with bold check):
        # Android's fonts lack it. U+2612 draws as a plain box everywhere tested
        mark = '\u2612' if m.group(2) in 'xX' else '\u2610'
        return f'<li class="task" style="list-style-type:none">{m.group(1) or ""}{mark} '
    return TASK_ITEM.sub(box, html)

def escape_html(text):
    return text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')

def safe_href(url):
    """Only web and mail links; anything else is shown as text"""
    return re.match(r'(?i)^(https?://|mailto:)', url) is not None

# Slack inline marks: *bold*, _italic_, ~strike~. A mark opens before a non-space and
# closes after one, and is not part of a word, so snake_case and 2*3*4 stay as they are
SLACK_MARKS = [(re.compile(rf'(?<![\w{re.escape(m)}]){re.escape(m)}(?=\S)(.+?)(?<=\S){re.escape(m)}(?![\w{re.escape(m)}])'), tag)
               for m, tag in (('*', 'b'), ('_', 'i'), ('~', 's'))]
SLACK_TOKEN = re.compile(r'```(.+?)```|`([^`\n]+)`|<((?:https?://|mailto:)[^|>\s]+)(?:\|([^>]*))?>')

def slack_inline(text):
    """One line of Slack markup to HTML: code spans and <url|label> links first, since
    marks inside them are literal, then bold, italic and strike in the rest"""
    out, pos = [], 0
    def marks(segment):
        segment = escape_html(segment)
        for pattern, tag in SLACK_MARKS:
            segment = pattern.sub(rf'<{tag}>\1</{tag}>', segment)
        return segment
    for match in SLACK_TOKEN.finditer(text):
        out.append(marks(text[pos:match.start()]))
        code = match.group(1) if match.group(1) is not None else match.group(2)
        if code is not None:
            out.append(f'<code>{escape_html(code)}</code>')
        else:
            url = match.group(3)
            label = match.group(4) or url
            out.append(f'<a href="{escape_html(url)}">{marks(label)}</a>')
        pos = match.end()
    out.append(marks(text[pos:]))
    return ''.join(out)

SLACK_BULLET = re.compile(r'^\s*(?:[-*•◦▪])\s+(.*)$')
SLACK_NUMBERED = re.compile(r'^\s*\d+[.)]\s+(.*)$')

def slack_to_html(text):
    """Slack's mrkdwn: *bold*, _italic_, ~strike~, `code`, ```code blocks```, > quotes,
    <url|label> links, and the - / • / 1. lists Slack's composer turns into lists.
    Single newlines are line breaks, blank lines end a paragraph."""
    blocks = []          # finished HTML blocks
    para = []            # lines of the paragraph being built
    quote = []           # lines of the quote being built
    items, list_tag = [], None

    def flush_para():
        if para:
            blocks.append('<p>' + '<br>'.join(slack_inline(line) for line in para) + '</p>')
            para.clear()
    def flush_quote():
        if quote:
            blocks.append('<blockquote>' + '<br>'.join(slack_inline(line) for line in quote) + '</blockquote>')
            quote.clear()
    def flush_list():
        nonlocal list_tag
        if items:
            blocks.append(f'<{list_tag}>' + ''.join(f'<li>{slack_inline(i)}</li>' for i in items) + f'</{list_tag}>')
            items.clear()
        list_tag = None
    def flush_all():
        flush_para(); flush_quote(); flush_list()

    lines = text.replace('\r\n', '\n').split('\n')
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.lstrip().startswith('```'):
            # A code block: from this ``` to the next, which may be on the same line
            flush_all()
            body = line.lstrip()[3:]
            rest = ''
            if '```' in body:
                code, rest = body.split('```', 1)
            else:
                code_lines = [body] if body else []
                i += 1
                while i < len(lines) and '```' not in lines[i]:
                    code_lines.append(lines[i])
                    i += 1
                if i < len(lines):
                    tail, rest = lines[i].split('```', 1)
                    if tail:
                        code_lines.append(tail)
                code = '\n'.join(code_lines)
            blocks.append(f'<pre><code>{escape_html(code)}</code></pre>')
            if rest.strip():
                # Text after the closing ``` on its line is a line of its own
                lines[i] = rest.lstrip()
                continue
        elif line.startswith('>>>'):
            # Slack's >>> quotes the rest of the message
            flush_all()
            quote.extend([line[3:].lstrip(' ')] + lines[i + 1:])
            break
        elif line.startswith('>'):
            flush_para(); flush_list()
            quote.append(line[1:].lstrip(' '))
        elif SLACK_BULLET.match(line) or SLACK_NUMBERED.match(line):
            flush_para(); flush_quote()
            bullet = SLACK_BULLET.match(line)
            tag = 'ul' if bullet else 'ol'
            if list_tag != tag:
                flush_list()
                list_tag = tag
            items.append((bullet or SLACK_NUMBERED.match(line)).group(1))
        elif not line.strip():
            flush_all()
        else:
            flush_quote(); flush_list()
            para.append(line)
        i += 1
    flush_all()
    return style_html('\n'.join(blocks))

class _TextExtractor(HTMLParser):
    """The readable text of an HTML fragment, with line breaks where blocks end"""
    BLOCKS = {'p', 'div', 'br', 'li', 'tr', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
              'blockquote', 'pre', 'ul', 'ol', 'table', 'hr'}
    SKIP = {'script', 'style', 'head', 'title'}
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.skipping = [], 0
    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skipping += 1
        elif tag == 'li':
            self.parts.append('\n- ')
        elif tag in self.BLOCKS:
            self.parts.append('\n')
    def handle_endtag(self, tag):
        if tag in self.SKIP:
            self.skipping = max(0, self.skipping - 1)
        elif tag in self.BLOCKS and tag != 'li':
            self.parts.append('\n')
    def handle_data(self, data):
        if not self.skipping:
            self.parts.append(data)

def html_to_text(fragment):
    extractor = _TextExtractor()
    extractor.feed(fragment)
    extractor.close()
    text = ''.join(extractor.parts)
    return re.sub(r'\n{3,}', '\n\n', '\n'.join(line.rstrip() for line in text.split('\n'))).strip()

def rtf_escape(text):
    """RTF text: backslash, braces and non-ASCII escaped (\\uN? takes a signed 16-bit
    value, so characters beyond the BMP go as their UTF-16 surrogate pair)"""
    out = []
    for ch in text:
        if ch in '\\{}':
            out.append('\\' + ch)
        elif ch == '\n':
            out.append('\\line ')
        elif ch == '\t':
            out.append('\\tab ')
        elif ord(ch) < 0x20:
            continue
        elif ord(ch) < 0x80:
            out.append(ch)
        else:
            code = ord(ch)
            units = [code] if code <= 0xFFFF else [0xD800 + ((code - 0x10000) >> 10),
                                                   0xDC00 + ((code - 0x10000) & 0x3FF)]
            for unit in units:
                out.append(f'\\u{unit - 0x10000 if unit > 0x7FFF else unit}?')
    return ''.join(out)

class _RtfWriter(HTMLParser):
    """RTF for the HTML this client produces (and the common tags of pasted HTML):
    paragraphs, headings, bold/italic/strike, code, code blocks, quotes, lists, links,
    and tables as tab-separated rows. Other tags keep their text and lose their look."""
    INLINE = {'b': '\\b ', 'strong': '\\b ', 'i': '\\i ', 'em': '\\i ', 's': '\\strike ',
              'del': '\\strike ', 'strike': '\\strike ', 'u': '\\ul ', 'code': '\\f1 '}
    HEADING_SIZE = {'h1': 36, 'h2': 32, 'h3': 28, 'h4': 24, 'h5': 22, 'h6': 22}   # half-points
    SKIP = {'script', 'style', 'head', 'title'}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.lists = []          # stack of [tag, next number]
        self.quote = 0
        self.pre = 0
        self.skipping = 0
        self.link = []           # hrefs of open <a>
        self.cells = 0           # cells written in the current table row
        self.at_start = True     # nothing written in the current paragraph yet
        self.item_empty = False  # a list item just started: its first <p> continues its line

    def new_paragraph(self, extra=''):
        if not self.at_start:
            self.out.append('\\par\n')
        indent = 360 * (len(self.lists) + self.quote)
        self.out.append(f'\\pard\\sa120\\li{indent}{extra} ')
        self.at_start = True

    def handle_starttag(self, tag, attrs):
        if tag not in ('p', 'div', 'li'):
            self.item_empty = False
        if tag in self.SKIP:
            self.skipping += 1
        elif tag in self.INLINE:
            self.out.append('{' + self.INLINE[tag])
        elif tag in self.HEADING_SIZE:
            self.new_paragraph()
            self.out.append('{\\b\\fs%d ' % self.HEADING_SIZE[tag])
        elif tag in ('p', 'div') and self.item_empty:
            # A loose list wraps each item's text in <p>: keep it on the bullet's line
            self.item_empty = False
        elif tag in ('p', 'div', 'tr'):
            self.new_paragraph()
            self.cells = 0
        elif tag == 'blockquote':
            self.quote += 1
            self.new_paragraph()
        elif tag == 'pre':
            self.pre += 1
            self.new_paragraph()
            self.out.append('{\\f1 ')
        elif tag in ('ul', 'ol'):
            self.lists.append([tag, 1])
        elif tag == 'li' and dict(attrs).get('class') == 'task':
            # The box character starts the item's text, in place of the bullet
            self.new_paragraph('\\fi-360')
            self.at_start = False
            self.item_empty = True
        elif tag == 'li':
            marker = '\\bullet'
            if self.lists and self.lists[-1][0] == 'ol':
                marker = f'{self.lists[-1][1]}.'
                self.lists[-1][1] += 1
            self.new_paragraph('\\fi-360')
            self.out.append(f'{marker}\\tab ')
            self.at_start = False
            self.item_empty = True
        elif tag in ('td', 'th'):
            if self.cells:
                self.out.append('\\tab ')
            self.cells += 1
            if tag == 'th':
                self.out.append('{\\b ')
        elif tag == 'br':
            self.out.append('\\line ')
        elif tag == 'hr':
            self.new_paragraph()
            self.out.append('\\brdrb\\brdrs\\brdrw10\\brsp20 ')
            self.at_start = False
        elif tag == 'a':
            href = dict(attrs).get('href') or ''
            if safe_href(href):
                self.out.append('{\\field{\\*\\fldinst{HYPERLINK "%s"}}{\\fldrslt{\\ul ' % rtf_escape(href).replace('"', ''))
                self.link.append(True)
            else:
                self.link.append(False)

    def handle_endtag(self, tag):
        if tag in self.SKIP:
            self.skipping = max(0, self.skipping - 1)
        elif tag in self.INLINE:
            self.out.append('}')
        elif tag in self.HEADING_SIZE:
            self.out.append('}')
        elif tag == 'th':
            self.out.append('}')
        elif tag == 'blockquote':
            self.quote = max(0, self.quote - 1)
            self.new_paragraph()
        elif tag == 'pre':
            self.pre = max(0, self.pre - 1)
            self.out.append('}')
        elif tag in ('ul', 'ol'):
            if self.lists:
                self.lists.pop()
            self.new_paragraph()
        elif tag == 'a' and self.link:
            if self.link.pop():
                self.out.append('}}}')

    def handle_data(self, data):
        if self.skipping:
            return
        if not self.pre:
            # Whitespace with a newline between tags is layout, not text
            if not data.strip() and '\n' in data:
                return
            # HTML whitespace: runs collapse to one space, and a newline is not a break
            data = re.sub(r'\s+', ' ', data)
            if self.at_start:
                data = data.lstrip()
        else:
            data = data.rstrip('\n') if data.endswith('\n') else data
        if data:
            self.item_empty = False
            self.out.append(rtf_escape(data))
            self.at_start = False

def rtf_open_groups(body):
    """Braces opened minus braces closed in RTF, skipping escaped ones: a brace after a
    backslash is escaped only when that backslash is not itself escaped (text ending in
    a backslash, as in C:\\dir\\, writes \\\\ just before a group closes)"""
    depth, i = 0, 0
    while i < len(body):
        ch = body[i]
        if ch == '\\':
            i += 2          # a control symbol or escaped character: skip the next one
            continue
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
        i += 1
    return depth

def html_to_rtf(fragment):
    writer = _RtfWriter()
    writer.feed(fragment)
    writer.close()
    body = ''.join(writer.out)
    # Unbalanced HTML must not unbalance the RTF: close what is still open
    body += '}' * max(rtf_open_groups(body), 0)
    return ('{\\rtf1\\ansi\\ansicpg1252\\deff0\\uc1'
            '{\\fonttbl{\\f0\\fswiss Calibri;}{\\f1\\fmodern Consolas;}}'
            '\\f0\\fs22\n' + body + '\\par\n}')

def clipboard_content(text, fmt='plain'):
    """(plain text, HTML fragment, RTF document) for text in one of CLIPBOARD_FORMATS;
    the last two are None for 'plain'"""
    if fmt == 'plain':
        return text, None, None
    if fmt == 'markdown':
        plain, html = text, markdown_to_html(text)
    elif fmt == 'slack':
        plain, html = text, slack_to_html(text)
    elif fmt == 'html':
        plain, html = html_to_text(text), text
    else:
        raise FormatError(f"Unknown format '{fmt}'; use one of: {', '.join(CLIPBOARD_FORMATS)}")
    return plain, html, html_to_rtf(html)

def paste_text(text, ip=None, port=DEFAULT_PORT, fmt='plain'):
    """Send text to be pasted to clipboard, with HTML and RTF copies for the rich formats"""
    try:
        plain, html, rtf = clipboard_content(text, fmt)
    except FormatError as e:
        print(f"Error: {e}", file=sys.stderr)
        return False
    message = {"type": "paste", "text": plain}
    if html is not None:
        message["html"] = html
        message["rtf"] = rtf
    return send_to_netpaste(json.dumps(message), ip, port)

def open_explorer(path, ip=None, port=DEFAULT_PORT):
    """Send file explorer request"""
    # Resolve to absolute path
    explorer_message = path_message("explorer", path)
    log(f"Sending explorer message: {explorer_message}")
    return send_to_netpaste(explorer_message, ip, port)

def open_file(path, ip=None, port=DEFAULT_PORT):
    """Send file open request"""
    # Resolve to absolute path
    file_message = path_message("open_file", path)
    log(f"Sending file open message: {file_message}")
    return send_to_netpaste(file_message, ip, port)

def open_url(url, ip=None, port=DEFAULT_PORT):
    """Send URL open request"""
    url_message = json.dumps({"type": "open_url", "url": url})
    log(f"Sending URL open message: {url_message}")
    return send_to_netpaste(url_message, ip, port)

def send_notification(message, ip=None, port=DEFAULT_PORT):
    """Send notification request"""
    notify_message = json.dumps({"type": "notification", "message": message})
    log(f"Sending notification: {message}")
    return send_to_netpaste(notify_message, ip, port)

def get_tmux_buffer():
    """Get the current tmux paste buffer contents"""
    try:
        # Check if we're in a tmux session
        if 'TMUX' not in os.environ:
            print("Not in a tmux session", file=sys.stderr)
            return None

        # Get tmux buffer contents
        result = subprocess.run(
            ['tmux', 'show-buffer'],
            capture_output=True,
            text=True,
            check=True
        )

        return result.stdout
    except subprocess.CalledProcessError as e:
        if "no buffers" in e.stderr.lower():
            print("No tmux buffer available", file=sys.stderr)
        else:
            print(f"Error reading tmux buffer: {e.stderr}", file=sys.stderr)
        return None
    except FileNotFoundError:
        print("tmux command not found", file=sys.stderr)
        return None
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return None

def open_vscode(path, ip=None, port=DEFAULT_PORT):
    """Send VS Code open request"""
    # Resolve to absolute path
    vscode_message = path_message("vscode", path)
    log(f"Sending VS Code open request: {vscode_message}")
    return send_to_netpaste(vscode_message, ip, port)

def restart_netpaste(ip=None, port=DEFAULT_PORT):
    """Send restart request to NetPaste"""
    restart_message = json.dumps({"type": "restart"})
    print("Sending restart request...", file=sys.stderr)
    return send_to_netpaste(restart_message, ip, port)

def get_text_from_server(prompt="Enter text:", ip=None, port=DEFAULT_PORT):
    """Request text input from server and return the text"""
    get_text_message = json.dumps({
        "type": "get_text",
        "prompt": prompt
    })
    log(f"Requesting text input from server: {prompt}")
    response = send_to_netpaste_with_response(get_text_message, ip, port, timeout=USER_INPUT_TIMEOUT)

    if response and response.get("type") == "text_response":
        if response.get("status") == "success":
            text = response.get("text", "")
            return text if isinstance(text, str) else str(text)
        elif response.get("status") == "cancelled":
            log("User cancelled text input")
            return None
        else:
            print(f"Error: {printable(response.get('message', 'Unknown error'))}", file=sys.stderr)
            return None
    else:
        print("Invalid or no response from server", file=sys.stderr)
        return None

def save_received_file(directory, filename, content):
    """Write content to a new file in directory and return its path. Only the last
    component of filename is used, and an existing file (or symlink) is never written
    through or replaced: a taken name becomes "name (1).ext", "name (2).ext" and so on.
    Raises ValueError for a name that is empty, '.', '..' or has control characters."""
    name = os.path.basename(str(filename).replace('\\', '/'))
    if name in ('', '.', '..') or CONTROL_CHARS.search(name):
        raise ValueError(f"unusable file name from server: {printable(filename)!r}")
    stem, ext = os.path.splitext(name)
    for attempt in range(1000):
        candidate = name if attempt == 0 else f"{stem} ({attempt}){ext}"
        path = os.path.join(directory, candidate)
        try:
            # O_EXCL: never an existing file; O_NOFOLLOW: never through a symlink
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o666)
        except FileExistsError:
            continue
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(content)
        except BaseException:
            os.unlink(path)
            raise
        if candidate != name:
            print(f"{name} already exists in {directory}; saved as {candidate}", file=sys.stderr)
        return path
    raise ValueError(f"too many files named like {name} in {directory}")

def get_file_from_server(destination_dir=".", ip=None, port=DEFAULT_PORT):
    """Request file from server via file selector and save to destination directory"""
    if not os.path.isdir(destination_dir):
        print(f"Error: '{destination_dir}' is not a directory", file=sys.stderr)
        return None
    get_file_message = json.dumps({
        "type": "get_file",
        "destination": os.path.abspath(destination_dir)
    })
    log(f"Requesting file from server to save in: {destination_dir}")
    response = send_to_netpaste_with_response(get_file_message, ip, port, timeout=USER_INPUT_TIMEOUT)

    if response and response.get("type") == "file_response":
        if response.get("status") == "success":
            filename = response.get("filename")
            content_b64 = response.get("content")

            # An empty file arrives as content ""
            if not isinstance(filename, str) or not filename or not isinstance(content_b64, str):
                print("Error: Invalid file response from server", file=sys.stderr)
                return None

            try:
                file_content = base64.b64decode(content_b64, validate=True)
                dest_path = save_received_file(destination_dir, filename, file_content)
                log(f"File saved successfully: {dest_path}")
                return dest_path
            except Exception as e:
                print(f"Error saving file: {e}", file=sys.stderr)
                return None
        elif response.get("status") == "cancelled":
            log("User cancelled file selection")
            return None
        else:
            print(f"Error: {printable(response.get('message', 'Unknown error'))}", file=sys.stderr)
            return None
    else:
        print("Invalid or no response from server", file=sys.stderr)
        return None

def paste_from_stdin(ip=None, port=DEFAULT_PORT, fmt='plain'):
    """Read from stdin and paste"""
    try:
        data = sys.stdin.read()
        if not data.strip():
            print("No data received from stdin", file=sys.stderr)
            return False
        return paste_text(data, ip, port, fmt)
    except KeyboardInterrupt:
        print("\nOperation cancelled")
        return False

def run_mcp_server():
    """Run netpaste as an MCP server"""
    try:
        from mcp.server.mcpserver import MCPServer
    except ImportError as e:
        print(f"MCP server support requires 'mcp>=2' package: {e}", file=sys.stderr)
        print("Install with: pip install 'mcp[cli]>=2'", file=sys.stderr)
        exit(1)
    
    # Skills for the np* commands (client/skills/<name>/SKILL.md), served over the MCP
    # Skills extension so every Claude Code session with this server gets them. The
    # extension is in beta in the SDK; without it the tools are still served
    extensions = []
    try:
        from mcp.extensions.skills.server import Skills
        extensions.append(Skills(Path(__file__).resolve().parent / 'skills'))
    except Exception as e:
        print(f"NetPaste skills not served: {e}", file=sys.stderr)

    # Create MCPServer instance
    mcp = MCPServer(
        "NetPaste",
        extensions=extensions,
        instructions=(
            "NetPaste MCP Server - Send data to Windows clipboard and control Windows applications from Linux/WSL. "
            "The user may refer to tools by their shell alias names:\n"
            "  np / npf       -> send_to_clipboard / send_file_to_clipboard\n"
            "  npd            -> open_explorer\n"
            "  npo            -> open_file_with_default\n"
            "  npcode         -> open_in_vscode\n"
            "  npurl          -> open_url_in_browser\n"
            "  npnotify       -> send_notification\n"
            "  npls           -> send_ls_output\n"
            "  npgit          -> send_git_output\n"
            "  nppath         -> send_current_path\n"
            "  npt            -> send_tmux_buffer_to_clipboard\n"
            "  nptget         -> get_tmux_buffer_contents\n"
            "  npr            -> restart_netpaste_server\n"
            "  npget          -> get_text_input_from_server\n"
            "  npgetfile      -> get_file_from_server_to_current_dir\n"
            "When the user says something like 'npd this directory' or 'np that output', "
            "use the corresponding MCP tool, not the netpaste.py command line.\n"
            "Formatting: text written in markdown or Slack markup that will be pasted into "
            "email, Slack, Google Docs, Word or Outlook needs format='markdown' or 'slack' "
            "(or 'html'), or it pastes as raw marks. Pick the format the text is written in, "
            "from its content: *x* is bold in Slack markup but italic in markdown. Code, logs, "
            "commands and anything going to a terminal or editor stay 'plain'. To send part of a "
            "file (only the body under a header, say), read it and pass that text to "
            "send_to_clipboard with a format. send_file_to_clipboard without a format takes it "
            "from the extension (.md markdown, .html html, else plain)."
        )
    )
    
    # NETPASTE_IP fixes the address. Otherwise each call passes None and
    # connect_to_server() tries the candidate addresses newest first, as the
    # shell commands do: the desktop's address can change while this server runs
    def current_ip():
        return os.environ.get('NETPASTE_IP')
    default_ip = current_ip() or get_windows_ip()
    default_port = int(os.environ.get('NETPASTE_PORT', DEFAULT_PORT))
    
    @mcp.tool()
    def send_to_clipboard(text: str, format: Literal['plain', 'markdown', 'slack', 'html'] = 'plain') -> str:
        """Send text to Windows clipboard via NetPaste.

        format: what the text is written in. 'plain' (default) puts only the text on
        the clipboard: right for code, logs, commands and anything pasted into a terminal
        or editor. 'markdown', 'slack' (Slack mrkdwn: *bold*, _italic_, `code`, > quote,
        <url|label>) and 'html' also put HTML and RTF copies there, so Slack, Gmail,
        Google Docs, Word and Outlook paste it formatted; without one, markdown prose
        pastes into those apps as raw marks. Decide from the content: *x* is bold in
        Slack markup but italic in markdown. Use this tool, with a format, to send part
        of a file."""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."
        
        try:
            clipboard_content(text, format)
        except FormatError as e:
            return f"Error: {e}"
        if paste_text(text, target_ip, default_port, format):
            suffix = '' if format == 'plain' else f' (as {format}, with HTML and RTF copies)'
            return f"Successfully sent {len(text)} characters to clipboard{suffix}"
        return "Failed to send text to clipboard"
    
    @mcp.tool()
    def send_file_to_clipboard(file_path: str, format: Optional[Literal['plain', 'markdown', 'slack', 'html']] = None) -> str:
        """Send file contents to Windows clipboard. format is as for send_to_clipboard:
        what the file is written in. Left out, it comes from the extension (.md and
        .markdown markdown, .html and .htm html, anything else plain); pass it when the
        extension is wrong, e.g. 'slack' for a .md file written in Slack markup."""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."
        
        try:
            with open(file_path, 'r') as f:
                content = f.read()
            note = None
            if format is None:
                format, note = format_for_filename(file_path)
            try:
                clipboard_content(content, format)
            except FormatError as e:
                return f"Error: {e}"
            if paste_text(content, target_ip, default_port, format):
                suffix = '' if format == 'plain' else f' as {format}'
                if note:
                    suffix += f' ({note})'
                return f"Successfully sent contents of {file_path} ({len(content)} characters) to clipboard{suffix}"
            return f"Failed to send contents of {file_path} to clipboard"
        except FileNotFoundError:
            return f"Error: File '{file_path}' not found"
        except Exception as e:
            return f"Error reading file: {e}"
    
    @mcp.tool()
    def open_explorer(path: str = ".") -> str:
        """Open Windows File Explorer at specified path"""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."
        
        # Resolve path
        resolved_path = os.path.abspath(path) if path else os.getcwd()
        
        explorer_message = path_message("explorer", resolved_path)
        if send_to_netpaste(explorer_message, target_ip, default_port):
            return f"Opened File Explorer at: {resolved_path}"
        return f"Failed to open File Explorer at: {resolved_path}"
    
    @mcp.tool()
    def open_file_with_default(file_path: str) -> str:
        """Open file with default Windows application"""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."
        
        if not os.path.exists(file_path):
            return f"Error: File '{file_path}' not found"
        
        abs_path = os.path.abspath(file_path)
        file_message = path_message("open_file", abs_path)
        
        if send_to_netpaste(file_message, target_ip, default_port):
            return f"Opened file: {abs_path}"
        return f"Failed to open file: {abs_path}"
    
    @mcp.tool()
    def open_url_in_browser(url: str) -> str:
        """Open a web link (http:// or https:// only) in the default Windows browser.

        Only http and https URLs are expected here. Anything else (file paths, UNC
        paths, other schemes) is started by Windows' shell, which can run programs;
        the desktop then shows a warning the user must accept."""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."
        
        url_message = json.dumps({"type": "open_url", "url": url})
        if send_to_netpaste(url_message, target_ip, default_port):
            return f"Opened URL: {url}"
        return f"Failed to open URL: {url}"
    
    @mcp.tool()
    def open_in_vscode(path: str) -> str:
        """Open file or folder in VS Code on Windows"""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."
        
        if open_vscode(path, target_ip, default_port):
            return f"Opened in VS Code: {path}"
        return f"Failed to open in VS Code: {path}"
    
    @mcp.tool()
    def send_notification(message: str) -> str:
        """Send notification to Windows desktop"""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."
        
        notify_message = json.dumps({"type": "notification", "message": message})
        if send_to_netpaste(notify_message, target_ip, default_port):
            return f"Sent notification: {message}"
        return "Failed to send notification"
    
    @mcp.tool()
    def send_ls_output(directory: str = ".") -> str:
        """Send ls -la output to Windows clipboard"""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."
        
        try:
            result = subprocess.run(
                ['ls', '-la', directory],
                capture_output=True,
                text=True,
                check=True
            )
            if paste_text(result.stdout, target_ip, default_port):
                return f"Sent ls output for {directory} to clipboard ({len(result.stdout)} characters)"
            return f"Failed to send ls output for {directory}"
        except subprocess.CalledProcessError as e:
            return f"Error running ls: {e.stderr}"
        except Exception as e:
            return f"Error: {e}"
    
    @mcp.tool() 
    def send_git_output(command: str = "status") -> str:
        """Send git command output to Windows clipboard (status, diff, or log)"""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."
        
        git_commands = {
            "status": ["git", "status"],
            "st": ["git", "status"],
            "diff": ["git", "diff"],
            "d": ["git", "diff"],
            "log": ["git", "log", "--oneline", "-10"],
            "l": ["git", "log", "--oneline", "-10"]
        }
        
        if command not in git_commands:
            return f"Error: Unknown git command '{command}'. Use: status, diff, or log"
        
        try:
            result = subprocess.run(
                git_commands[command],
                capture_output=True,
                text=True,
                check=True
            )
            if paste_text(result.stdout, target_ip, default_port):
                return f"Sent git {command} output to clipboard ({len(result.stdout)} characters)"
            return f"Failed to send git {command} output"
        except subprocess.CalledProcessError as e:
            return f"Error running git: {e.stderr}"
        except Exception as e:
            return f"Error: {e}"
    
    @mcp.tool()
    def send_current_path() -> str:
        """Send current working directory path to Windows clipboard"""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."

        cwd = os.getcwd()
        if paste_text(cwd, target_ip, default_port):
            return f"Sent current path to clipboard: {cwd}"
        return "Failed to send current path to clipboard"

    @mcp.tool()
    def get_tmux_buffer_contents() -> str:
        """Get the current tmux paste buffer contents and return as string"""
        buffer_contents = get_tmux_buffer()
        if buffer_contents is None:
            return ""
        return buffer_contents

    @mcp.tool()
    def send_tmux_buffer_to_clipboard() -> str:
        """Send tmux buffer contents to Windows clipboard (equivalent to npt command)"""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."

        buffer_contents = get_tmux_buffer()
        if buffer_contents is None:
            return "Error: Could not retrieve tmux buffer (not in tmux session or buffer empty)"

        if not buffer_contents:
            return "Tmux buffer is empty"

        if paste_text(buffer_contents, target_ip, default_port):
            return f"Sent tmux buffer to clipboard ({len(buffer_contents)} characters)"
        return "Failed to send tmux buffer to clipboard"

    @mcp.tool()
    def restart_netpaste_server() -> str:
        """Restart the NetPaste PowerShell server"""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."

        if restart_netpaste(target_ip, default_port):
            return "NetPaste server restart requested"
        return "Failed to restart NetPaste server"

    @mcp.tool()
    def get_text_input_from_server(prompt: str = "Enter text:") -> str:
        """Show a text input dialog on the server and return the entered text"""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."

        text = get_text_from_server(prompt, target_ip, default_port)
        if text is None:
            return "Text input cancelled by user"
        if text == "":
            return "(empty text returned)"
        return text

    @mcp.tool()
    def get_file_from_server_to_current_dir(destination_dir: str = ".") -> str:
        """Show a file selector dialog on the server and transfer selected file to specified directory"""
        target_ip = current_ip()
        if not target_ip and not candidate_addresses():
            return "Error: Could not determine the desktop's address (no mosh, Zellij or SSH login found). Set NETPASTE_IP."

        # Resolve destination directory
        dest_path = os.path.abspath(destination_dir)
        if not os.path.exists(dest_path):
            return f"Error: Destination directory '{dest_path}' does not exist"
        if not os.path.isdir(dest_path):
            return f"Error: '{dest_path}' is not a directory"

        result_path = get_file_from_server(dest_path, target_ip, default_port)
        if result_path is None:
            return "File selection cancelled by user or failed"
        return f"File saved to: {result_path}"

    # Run the MCP server
    # stdout carries the stdio JSON-RPC stream, so status output goes to stderr
    print(f"Starting NetPaste MCP Server...", file=sys.stderr)
    if default_ip:
        print(f"Default Windows IP: {default_ip}", file=sys.stderr)
    else:
        print("Warning: Could not auto-detect Windows IP", file=sys.stderr)
        print("Set NETPASTE_IP environment variable", file=sys.stderr)
    
    # Support running with stdio transport when called from MCP
    if 'stdio' in sys.argv:
        # Running via MCP with stdio transport
        mcp.run(transport='stdio')
    else:
        # Direct execution, use default transport
        mcp.run()

def main():
    parser = argparse.ArgumentParser(
        description="NetPaste Python client - Send clipboard data or open file explorer on Windows",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Auto-detect Windows IP and paste text
  echo "Hello World" | netpaste.py
  
  # Paste specific text
  netpaste.py -t "Some text to paste"
  
  # Open file explorer at path
  netpaste.py -e /home/user/documents
  
  # Open file explorer at current directory
  netpaste.py -e
  
  # Restart the PowerShell script
  netpaste.py -r
  
  # Specify Windows IP manually
  netpaste.py -i 192.168.1.100 -t "Hello"
  
  # Use different port
  netpaste.py -p 8888 -t "Hello"
        """
    )
    
    parser.add_argument('-i', '--ip', default=os.environ.get('NETPASTE_IP'),
                       help='Desktop address (default: NETPASTE_IP, else the newest mosh, Zellij or SSH '
                            'login; addresses that do not answer are skipped for older ones)')
    parser.add_argument('-F', '--format', choices=CLIPBOARD_FORMATS, default=None,
                       help='What the pasted text is written in (with -t, -s or piped input). '
                            'markdown, slack and html also put HTML and RTF copies on the clipboard, '
                            'so Slack, Gmail, Docs, Word and Outlook paste it formatted (default: plain, '
                            'or from --format-for)')
    parser.add_argument('--format-for', metavar='FILENAME',
                       help='Without --format, take the format from this file name\'s extension: '
                            '.md markdown (plain, with a note, if markdown-it-py is missing), '
                            '.html html, anything else plain. npf passes the file it sends')
    parser.add_argument('-p', '--port', type=int, default=DEFAULT_PORT,
                       help=f'Port number (default: {DEFAULT_PORT})')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Enable verbose output')
    parser.add_argument('-m', '--mcp', action='store_true',
                       help='Run as MCP server for Claude Code')
    
    # Optional positional argument for MCP stdio transport
    parser.add_argument('transport', nargs='?', choices=['stdio'], 
                       help=argparse.SUPPRESS)  # Hidden argument for MCP stdio mode
    
    # Action group - only one action at a time
    action_group = parser.add_mutually_exclusive_group()
    action_group.add_argument('-t', '--text', 
                             help='Text to paste to clipboard')
    action_group.add_argument('-e', '--explorer', nargs='?', const='.',
                             help='Path to open in file explorer (Unix path will be converted to F: drive). Uses current directory if no path specified.')
    action_group.add_argument('-o', '--open', 
                             help='File path to open with default application (Unix path will be converted to F: drive)')
    action_group.add_argument('-u', '--url',
                             help='URL to open in default Windows browser')
    action_group.add_argument('-n', '--notify',
                             help='Send notification message to Windows')
    action_group.add_argument('--vscode',
                             help='File or folder path to open in VS Code (Unix path will be converted to F: drive)')
    action_group.add_argument('-r', '--restart', action='store_true',
                             help='Restart the NetPaste PowerShell script')
    action_group.add_argument('-s', '--stdin', action='store_true',
                             help='Read text from stdin (default if no other action specified)')
    action_group.add_argument('-c', '--clear-secret', action='store_true',
                             help='Clear all stored server pairings')
    action_group.add_argument('--pair', action='store_true',
                             help='Pair with the server (confirm the code shown on both ends; needs a terminal)')
    action_group.add_argument('--tmux-buffer', action='store_true',
                             help='Output tmux buffer contents to stdout (for piping or inspection)')
    action_group.add_argument('--tmux-send', action='store_true',
                             help='Send tmux buffer contents to clipboard')
    action_group.add_argument('--get-text', nargs='?', const='Enter text:', metavar='PROMPT',
                             help='Show text input dialog on server and output entered text to stdout')
    action_group.add_argument('--get-file', nargs='?', const='.', metavar='DIR',
                             help='Show file selector on server and save selected file to directory (default: current directory)')

    args = parser.parse_args()
    if args.format is None:
        args.format = 'plain'
        if args.format_for:
            args.format, note = format_for_filename(args.format_for)
            if note:
                print(note, file=sys.stderr)
    
    # If MCP mode is requested, run MCP server instead
    if args.mcp or args.transport == 'stdio':
        run_mcp_server()
        return
    
    # Set global verbose flag
    global VERBOSE
    VERBOSE = args.verbose
    
    # Handle clear-secret action first
    if args.clear_secret:
        success = clear_secret()
        sys.exit(0 if success else 1)

    if args.pair:
        sys.exit(0 if pair_with_server(args.ip, args.port) else 1)

    # Handle tmux-buffer action
    if args.tmux_buffer:
        buffer_contents = get_tmux_buffer()
        if buffer_contents:
            print(buffer_contents, end='')
            sys.exit(0)
        else:
            sys.exit(1)

    # Handle tmux-send action
    if args.tmux_send:
        buffer_contents = get_tmux_buffer()
        if buffer_contents:
            success = paste_text(buffer_contents, args.ip, args.port)
            sys.exit(0 if success else 1)
        else:
            print("Error: Could not retrieve tmux buffer", file=sys.stderr)
            sys.exit(1)

    # Handle get-text action
    if args.get_text is not None:
        prompt = args.get_text
        text = get_text_from_server(prompt, args.ip, args.port)
        if text is not None:
            # Output to stdout without extra newline. On a terminal, without control
            # characters but newline and tab, so the text cannot carry escape sequences
            print(printable(text, keep='\n\t') if sys.stdout.isatty() else text, end='')
            sys.exit(0)
        else:
            sys.exit(1)

    # Handle get-file action
    if args.get_file is not None:
        dest_dir = args.get_file
        result_path = get_file_from_server(dest_dir, args.ip, args.port)
        if result_path:
            print(result_path)  # Output saved file path
            sys.exit(0)
        else:
            sys.exit(1)

    # If no action specified and stdin is available, default to stdin
    if not args.text and not args.explorer and not args.open and not args.url and not args.notify and not args.vscode and not args.restart and not args.stdin and not args.tmux_send and args.get_text is None and args.get_file is None:
        if not sys.stdin.isatty():  # Data available on stdin
            args.stdin = True
        else:
            parser.print_help()
            sys.exit(1)
    
    success = False
    
    if args.text:
        success = paste_text(args.text, args.ip, args.port, args.format)
    elif args.explorer is not None:
        # Pass the path directly - function will resolve it
        success = open_explorer(args.explorer, args.ip, args.port)
    elif args.open:
        success = open_file(args.open, args.ip, args.port)
    elif args.url:
        success = open_url(args.url, args.ip, args.port)
    elif args.notify:
        success = send_notification(args.notify, args.ip, args.port)
    elif args.vscode:
        success = open_vscode(args.vscode, args.ip, args.port)
    elif args.restart:
        success = restart_netpaste(args.ip, args.port)
    elif args.stdin:
        success = paste_from_stdin(args.ip, args.port, args.format)
    
    sys.exit(0 if success else 1)

if __name__ == "__main__":
    main()