#!/usr/bin/env python3
"""
File transfer server, version 3.

The server reads the port from port.info, gets clients over TCP and
saves their encrypted files. Every client gets its own thread.
Clients and files are saved in RAM and also in defensive.db (SQLite).
All numbers in the protocol are little endian.

The input from the network is not trusted, so every size and string
is checked before it is used.
"""

from __future__ import annotations

import dataclasses
import logging
import os
import re
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import IntEnum
from typing import Optional

# cksum.py is the file we got from the course
try:
    from cksum import calculate_cksum
except ImportError as _e:
    sys.stderr.write(
        f"FATAL: cannot import 'cksum.py' (must be next to server.py): {_e}\n"
    )
    sys.exit(1)

try:
    from Crypto.Cipher import AES, PKCS1_OAEP
    from Crypto.PublicKey import RSA
    from Crypto.Random import get_random_bytes
    from Crypto.Util.Padding import unpad
except ImportError as _e:
    sys.stderr.write(
        f"FATAL: PyCryptodome is required (pip install pycryptodome): {_e}\n"
    )
    sys.exit(1)

# ===== settings =====
SERVER_VERSION = 3
SUPPORTED_CLIENT_VERSIONS = frozenset({3})

# all the server files are in the same folder as server.py
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PORT_FILE = os.path.join(BASE_DIR, "port.info")
DEFAULT_PORT = 1369
MIN_PORT = 1
MAX_PORT = 65535
PORT_FILE_MAX_READ = 64          # a port has max 5 digits, so 64 is enough
DB_FILE = os.path.join(BASE_DIR, "defensive.db")
DB_TIMEOUT_SEC = 10              # wait for the DB if it is locked

LISTEN_HOST = ""                 # listen on all addresses
LISTEN_BACKLOG = 32
MAX_CONCURRENT_CLIENTS = 64      # max clients at the same time
SOCKET_TIMEOUT_SEC = 5 * 60.0    # close the connection after 5 min idle
ACCEPT_POLL_SEC = 1.0            # so Ctrl+C works on Windows
RECV_CHUNK = 64 * 1024

# ===== field sizes in bytes =====
CLIENT_ID_SIZE = 16
NAME_SIZE = 255                  # with the '\0' at the end
FILE_NAME_SIZE = 255             # with the '\0' at the end
PUBLIC_KEY_SIZE = 160            # RSA 1024 key from CryptoPP
AES_KEY_SIZE = 32                # AES-256
AES_BLOCK_SIZE = 16
AES_IV = bytes(AES_BLOCK_SIZE)   # the protocol uses IV of zeros
RSA_KEY_BITS = 1024
ENCRYPTED_AES_KEY_SIZE = RSA_KEY_BITS // 8   # 128 bytes
MAX_UINT32 = 0xFFFFFFFF

# request header: ClientID(16) | Version(1) | Code(2) | PayloadSize(4)
REQUEST_HEADER = struct.Struct("<16sBHI")
# response header: Version(1) | Code(2) | PayloadSize(4)
RESPONSE_HEADER = struct.Struct("<BHI")
# start of 828: ContentSize(4) | OrigFileSize(4) | PacketNumber(2) |
#               TotalPackets(2) | FileName(255)
SEND_FILE_PREFIX = struct.Struct(f"<IIHH{FILE_NAME_SIZE}s")
# payload of 1603: ClientID(16) | ContentSize(4) | FileName(255) | Cksum(4)
CRC_RESPONSE = struct.Struct(f"<{CLIENT_ID_SIZE}sI{FILE_NAME_SIZE}sI")

MAX_FILE_CHUNK = 16 * 1024 * 1024    # max encrypted data in one packet
MAX_FILE_SIZE = 64 * 1024 * 1024     # max size of the original file
MAX_CRC_RETRIES = 3                  # 901 can come 3 times, then 902

STORAGE_DIR = "received_files"       # files go to <dir>/<client id>/
STORAGE_ROOT = os.path.join(BASE_DIR, STORAGE_DIR)
DB_PATH_MAX = 255                    # max length of PathName in the DB
SAFE_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.()\-]*")
WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


# request codes from the client
class RequestCode(IntEnum):
    REGISTER = 825
    SEND_PUBLIC_KEY = 826
    RECONNECT = 827
    SEND_FILE = 828
    CRC_OK = 900
    CRC_RETRY = 901
    CRC_FAIL_ABORT = 902


# response codes of the server
class ResponseCode(IntEnum):
    REGISTER_OK = 1600
    REGISTER_FAILED = 1601
    PUBLIC_KEY_RECEIVED = 1602
    FILE_RECEIVED_CRC = 1603
    MESSAGE_ACK = 1604
    RECONNECT_OK = 1605
    RECONNECT_DENIED = 1606
    GENERAL_ERROR = 1607


# (min, max) payload size for every request code.
# if the size is not in range we don't read the payload at all.
_KEY_PAYLOAD = NAME_SIZE + PUBLIC_KEY_SIZE
PAYLOAD_LIMITS: dict[int, tuple[int, int]] = {
    RequestCode.REGISTER: (NAME_SIZE, NAME_SIZE),
    RequestCode.SEND_PUBLIC_KEY: (_KEY_PAYLOAD, _KEY_PAYLOAD),
    RequestCode.RECONNECT: (NAME_SIZE, NAME_SIZE),
    RequestCode.SEND_FILE: (
        SEND_FILE_PREFIX.size,
        SEND_FILE_PREFIX.size + MAX_FILE_CHUNK,
    ),
    RequestCode.CRC_OK: (FILE_NAME_SIZE, FILE_NAME_SIZE),
    RequestCode.CRC_RETRY: (FILE_NAME_SIZE, FILE_NAME_SIZE),
    RequestCode.CRC_FAIL_ABORT: (FILE_NAME_SIZE, FILE_NAME_SIZE),
}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(threadName)s) %(message)s",
)
log = logging.getLogger("server")


# ===== exceptions =====

# the client closed the connection
class ConnectionClosed(Exception):
    pass


# a bad request from the client.
# response = the code we send back, fatal = close the connection,
# payload = extra data for the response (for example the ID in 1606)
class ProtocolError(Exception):

    def __init__(
        self,
        message: str,
        response: ResponseCode = ResponseCode.GENERAL_ERROR,
        fatal: bool = False,
        payload: bytes = b"",
    ) -> None:
        super().__init__(message)
        self.response = response
        self.fatal = fatal
        self.payload = payload


# ===== port.info =====
def read_port(path: str = PORT_FILE) -> int:
    # if something is wrong with the file we use port 1369
    try:
        with open(path, "r", encoding="ascii") as f:
            text = f.read(PORT_FILE_MAX_READ).strip()
    except FileNotFoundError:
        log.warning("'%s' not found - using default port %d",
                    path, DEFAULT_PORT)
        return DEFAULT_PORT
    except (OSError, UnicodeDecodeError) as e:
        log.warning("Cannot read '%s' (%s) - using default port %d",
                    path, e, DEFAULT_PORT)
        return DEFAULT_PORT

    if not text.isdigit():
        log.warning("Invalid port value %r in '%s' - using default port %d",
                    text, path, DEFAULT_PORT)
        return DEFAULT_PORT
    port = int(text)
    if not MIN_PORT <= port <= MAX_PORT:
        log.warning("Port %d out of range in '%s' - using default port %d",
                    port, path, DEFAULT_PORT)
        return DEFAULT_PORT
    return port


# ===== helpers for the fields =====
def parse_fixed_string(field: bytes, field_name: str) -> str:
    # the string must end with '\0', not be empty,
    # and have only printable ASCII chars
    nul = field.find(b"\x00")
    if nul < 0:
        raise ProtocolError(f"{field_name}: missing NUL terminator")
    if nul == 0:
        raise ProtocolError(f"{field_name}: empty string")
    try:
        text = field[:nul].decode("ascii")
    except UnicodeDecodeError:
        raise ProtocolError(f"{field_name}: non-ASCII bytes") from None
    if not text.isprintable() or not text.strip():
        raise ProtocolError(
            f"{field_name}: non-printable characters or blank")
    return text


def validate_file_name(name: str) -> str:
    # only a simple file name is allowed (no folders, no "..").
    # allowed chars: letters, digits, space, _ - . ( )
    # it can't end with '.' or space and can't be CON, NUL etc.
    if not SAFE_FILE_NAME.fullmatch(name):
        raise ProtocolError(f"illegal file name {name!r}")
    if name[-1] in ". ":
        raise ProtocolError(f"file name ends with '.' or space: {name!r}")
    if name.split(".", 1)[0].upper() in WINDOWS_RESERVED:
        raise ProtocolError(f"reserved device name {name!r}")
    return name


def compute_crc(data: bytes) -> int:
    # uses the cksum.py of the course, same result as linux cksum
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("compute_crc expects a bytes-like object")
    crc = calculate_cksum(bytes(data))
    if not 0 <= crc <= MAX_UINT32:
        raise ValueError("CRC out of 32-bit range")
    return crc


def load_client_public_key(der: bytes) -> RSA.RsaKey:
    # check the key of the client: 160 bytes, public, 1024 bits.
    # we export it again and compare, so extra bytes are not allowed
    if len(der) != PUBLIC_KEY_SIZE:
        raise ProtocolError(
            f"public key must be {PUBLIC_KEY_SIZE} bytes, got {len(der)}")
    try:
        key = RSA.import_key(der)
    except (ValueError, IndexError, TypeError) as e:
        raise ProtocolError(f"invalid RSA public key ({e})") from None
    if key.has_private():
        raise ProtocolError("expected a public key, got a private key")
    if key.size_in_bits() != RSA_KEY_BITS:
        raise ProtocolError(
            f"RSA key must be {RSA_KEY_BITS} bits, "
            f"got {key.size_in_bits()}")
    if key.export_key(format="DER") != der:
        raise ProtocolError("public key is not in X.509 DER format")
    return key


def encrypt_aes_key(public_key: RSA.RsaKey, aes_key: bytes) -> bytes:
    # RSA OAEP with SHA1, the same as OAEP<SHA> in CryptoPP
    encrypted = PKCS1_OAEP.new(public_key).encrypt(aes_key)
    if len(encrypted) != ENCRYPTED_AES_KEY_SIZE:
        raise ValueError("unexpected RSA ciphertext length")
    return encrypted


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ===== data in RAM and in the DB =====

# one client (a row in the clients table)
@dataclass
class ClientRecord:
    client_id: bytes                     # 16 bytes
    name: str
    public_key: Optional[bytes] = None   # 160 bytes, after 826
    last_seen: str = ""
    aes_key: Optional[bytes] = None      # 32 bytes


# one file (a row in the files table)
@dataclass
class FileRecord:
    client_id: bytes
    file_name: str
    path_name: str
    verified: bool = False


# works with the SQLite DB. every call opens a new connection,
# and a lock makes it safe to use from many threads
class Database:

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS clients (
        ID        BLOB PRIMARY KEY CHECK (length(ID) = 16),
        Name      TEXT NOT NULL UNIQUE
                  CHECK (length(Name) BETWEEN 1 AND 254),
        PublicKey BLOB CHECK (PublicKey IS NULL OR length(PublicKey) = 160),
        LastSeen  TEXT NOT NULL,
        AESKey    BLOB CHECK (AESKey IS NULL OR length(AESKey) = 32)
    );
    CREATE TABLE IF NOT EXISTS files (
        ID        BLOB NOT NULL CHECK (length(ID) = 16),
        FileName  TEXT NOT NULL
                  CHECK (length(FileName) BETWEEN 1 AND 254),
        PathName  TEXT NOT NULL
                  CHECK (length(PathName) BETWEEN 1 AND 255),
        Verified  INTEGER NOT NULL DEFAULT 0 CHECK (Verified IN (0, 1)),
        PRIMARY KEY (ID, FileName),
        FOREIGN KEY (ID) REFERENCES clients(ID) ON DELETE CASCADE
    );
    """

    def __init__(self, path: str = DB_FILE) -> None:
        self._path = path
        self._lock = threading.Lock()
        conn = self._connect()
        try:
            conn.executescript(self.SCHEMA)
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, timeout=DB_TIMEOUT_SEC)
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _execute(self, sql: str, params: tuple = ()) -> None:
        with self._lock:
            conn = self._connect()
            try:
                with conn:             # commit, or rollback if error
                    conn.execute(sql, params)
            finally:
                conn.close()

    def _query(self, sql: str, params: tuple = ()) -> list[tuple]:
        with self._lock:
            conn = self._connect()
            try:
                return conn.execute(sql, params).fetchall()
            finally:
                conn.close()

    # clients table
    def load_clients(self) -> list[ClientRecord]:
        rows = self._query(
            "SELECT ID, Name, PublicKey, LastSeen, AESKey FROM clients")
        result = []
        for cid, name, pub, seen, aes in rows:
            # check the rows from the DB too, we skip bad ones
            valid = (isinstance(cid, bytes) and len(cid) == CLIENT_ID_SIZE
                     and isinstance(name, str))
            if not valid:
                log.warning("Skipping corrupt client row in DB")
                continue
            result.append(ClientRecord(cid, name, pub, seen or "", aes))
        return result

    def insert_client(self, rec: ClientRecord) -> None:
        self._execute(
            "INSERT INTO clients (ID, Name, PublicKey, LastSeen, AESKey) "
            "VALUES (?, ?, ?, ?, ?)",
            (rec.client_id, rec.name, rec.public_key, rec.last_seen,
             rec.aes_key),
        )

    def update_last_seen(self, client_id: bytes, when: str) -> None:
        self._execute("UPDATE clients SET LastSeen = ? WHERE ID = ?",
                      (when, client_id))

    def update_keys(self, client_id: bytes, public_key: bytes,
                    aes_key: bytes) -> None:
        self._execute(
            "UPDATE clients SET PublicKey = ?, AESKey = ? WHERE ID = ?",
            (public_key, aes_key, client_id))

    def update_aes_key(self, client_id: bytes, aes_key: bytes) -> None:
        self._execute("UPDATE clients SET AESKey = ? WHERE ID = ?",
                      (aes_key, client_id))

    # files table
    def upsert_file(self, rec: FileRecord) -> None:
        # insert the file, or update it if it is already there
        self._execute(
            "INSERT INTO files (ID, FileName, PathName, Verified) "
            "VALUES (?, ?, ?, ?) "
            "ON CONFLICT(ID, FileName) DO UPDATE SET "
            "PathName = excluded.PathName, Verified = excluded.Verified",
            (rec.client_id, rec.file_name, rec.path_name,
             int(rec.verified)),
        )

    def set_file_verified(self, client_id: bytes, file_name: str,
                          verified: bool) -> None:
        self._execute(
            "UPDATE files SET Verified = ? WHERE ID = ? AND FileName = ?",
            (int(verified), client_id, file_name))

    def delete_file(self, client_id: bytes, file_name: str) -> None:
        self._execute("DELETE FROM files WHERE ID = ? AND FileName = ?",
                      (client_id, file_name))

    def load_files(self) -> list[FileRecord]:
        rows = self._query(
            "SELECT ID, FileName, PathName, Verified FROM files")
        result = []
        for cid, fname, path, verified in rows:
            valid = (isinstance(cid, bytes) and len(cid) == CLIENT_ID_SIZE
                     and isinstance(fname, str) and isinstance(path, str))
            if not valid:
                log.warning("Skipping corrupt file row in DB")
                continue
            result.append(FileRecord(cid, fname, path, bool(verified)))
        return result


# list of the clients in RAM. every change is saved to the DB too
class ClientRegistry:

    def __init__(self, db: Database) -> None:
        self._db = db
        self._lock = threading.Lock()
        self._by_id: dict[bytes, ClientRecord] = {}
        self._by_name: dict[str, ClientRecord] = {}
        for rec in db.load_clients():
            self._by_id[rec.client_id] = rec
            self._by_name[rec.name] = rec
        log.info("Loaded %d client(s) from database", len(self._by_id))

    def register(self, name: str) -> Optional[bytes]:
        # returns the new ID, or None if the name is already used
        with self._lock:
            if name in self._by_name:
                return None
            # uuid4 is random. the loop is just in case we get the same ID
            while True:
                cid = uuid.uuid4().bytes
                if cid not in self._by_id:
                    break
            rec = ClientRecord(client_id=cid, name=name,
                               last_seen=now_iso())
            try:
                self._db.insert_client(rec)      # save to the DB first
            except sqlite3.IntegrityError:
                return None
            self._by_id[cid] = rec               # and then to RAM
            self._by_name[name] = rec
            return cid

    def get(self, client_id: bytes) -> Optional[ClientRecord]:
        # returns a copy, so other threads can't change it while we use it
        with self._lock:
            rec = self._by_id.get(client_id)
            return dataclasses.replace(rec) if rec is not None else None

    def set_keys(self, client_id: bytes, public_key: bytes,
                 aes_key: bytes) -> bool:
        with self._lock:
            rec = self._by_id.get(client_id)
            if rec is None:
                return False
            self._db.update_keys(client_id, public_key, aes_key)
            rec.public_key = public_key
            rec.aes_key = aes_key
            return True

    def set_aes_key(self, client_id: bytes, aes_key: bytes) -> bool:
        with self._lock:
            rec = self._by_id.get(client_id)
            if rec is None:
                return False
            self._db.update_aes_key(client_id, aes_key)
            rec.aes_key = aes_key
            return True

    def touch(self, client_id: bytes) -> None:
        # update LastSeen of the client
        with self._lock:
            rec = self._by_id.get(client_id)
            if rec is None:
                return
            rec.last_seen = now_iso()
            when = rec.last_seen
        try:
            self._db.update_last_seen(client_id, when)
        except sqlite3.Error as e:
            log.warning("Failed to update LastSeen: %s", e)


# the files we got from the clients.
# saved in received_files/<client id>/<name>, in RAM and in the DB
class FileStore:

    def __init__(self, db: Database, root: str = STORAGE_ROOT) -> None:
        self._db = db
        self._root = os.path.realpath(root)
        self._lock = threading.Lock()
        self._files: dict[tuple[bytes, str], FileRecord] = {}
        os.makedirs(self._root, exist_ok=True)
        for rec in db.load_files():
            self._files[(rec.client_id, rec.file_name)] = rec
        log.info("Loaded %d file record(s) from database", len(self._files))

    @staticmethod
    def relative_path(client_id: bytes, file_name: str) -> str:
        return f"{STORAGE_DIR}/{client_id.hex()}/{file_name}"

    def check_path(self, client_id: bytes, file_name: str) -> str:
        # extra check that the path stays inside the folder of the client
        if len(self.relative_path(client_id, file_name)) > DB_PATH_MAX:
            raise ProtocolError("file name too long for storage path")
        full = os.path.realpath(
            os.path.join(self._root, client_id.hex(), file_name))
        inside = (os.path.commonpath([full, self._root]) == self._root
                  and os.path.dirname(os.path.dirname(full)) == self._root)
        if not inside:
            raise ProtocolError(
                f"file path escapes storage directory: {file_name!r}")
        return full

    def save(self, client_id: bytes, file_name: str, data: bytes) -> None:
        # write to a temp file and then rename it,
        # so we never have half a file on the disk
        full = self.check_path(client_id, file_name)
        rec = FileRecord(client_id, file_name,
                         self.relative_path(client_id, file_name), False)
        folder = os.path.dirname(full)
        with self._lock:
            os.makedirs(folder, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=folder, prefix=".upload-")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                os.replace(tmp, full)
            except BaseException:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                raise
            self._db.upsert_file(rec)
            self._files[(client_id, file_name)] = rec

    def set_verified(self, client_id: bytes, file_name: str) -> None:
        with self._lock:
            self._db.set_file_verified(client_id, file_name, True)
            rec = self._files.get((client_id, file_name))
            if rec is not None:
                rec.verified = True

    def remove(self, client_id: bytes, file_name: str) -> None:
        # delete the file from the disk, the DB and RAM
        full = self.check_path(client_id, file_name)
        with self._lock:
            try:
                os.remove(full)
            except FileNotFoundError:
                pass
            self._db.delete_file(client_id, file_name)
            self._files.pop((client_id, file_name), None)


# ===== socket helpers =====
def recv_exact(sock: socket.socket, size: int) -> bytes:
    # read exactly size bytes (the size was checked before)
    buf = bytearray(size)
    view = memoryview(buf)
    received = 0
    while received < size:
        n = sock.recv_into(view[received:], min(size - received, RECV_CHUNK))
        if n == 0:
            raise ConnectionClosed(
                f"peer closed after {received}/{size} bytes")
        received += n
    return bytes(buf)


def send_response(sock: socket.socket, code: ResponseCode,
                  payload: bytes = b"") -> None:
    header = RESPONSE_HEADER.pack(SERVER_VERSION, int(code), len(payload))
    sock.sendall(header + payload)


# one request after we read it from the socket
@dataclass
class Request:
    client_id: bytes
    version: int
    code: int
    payload: bytes


# a file that is coming in 828 packets
@dataclass
class IncomingTransfer:
    client_id: bytes
    file_name: str
    orig_size: int
    total_packets: int
    expected_size: int     # size after encryption (padding adds 1-16)
    aes_key: bytes         # the key from the time of packet 1
    next_packet: int = 1
    buffer: bytearray = dataclasses.field(default_factory=bytearray)


# a file we got, and we wait for the client to say if the CRC is ok
@dataclass
class PendingFile:
    client_id: bytes
    file_name: str
    retries: int = 0
    awaiting_resend: bool = False   # True after 901, until the file is sent


# ===== handling one connection =====

# handles all the requests that come on one connection
class ClientSession:

    def __init__(self, sock: socket.socket, addr: tuple,
                 registry: ClientRegistry, files: FileStore) -> None:
        self.sock = sock
        self.addr = f"{addr[0]}:{addr[1]}"
        self.registry = registry
        self.files = files
        self.transfer: Optional[IncomingTransfer] = None
        self.pending: Optional[PendingFile] = None

    def read_request(self) -> Request:
        raw_header = recv_exact(self.sock, REQUEST_HEADER.size)
        client_id, version, code, payload_size = \
            REQUEST_HEADER.unpack(raw_header)

        limits = PAYLOAD_LIMITS.get(code)
        if limits is None:
            # unknown code - we don't know how much to skip, so we close
            raise ProtocolError(f"unknown request code {code}", fatal=True)
        low, high = limits
        if not low <= payload_size <= high:
            # bad size - we don't read it and close the connection
            raise ProtocolError(
                f"code {code}: payload size {payload_size} "
                f"not in [{low}, {high}]", fatal=True)

        payload = recv_exact(self.sock, payload_size)

        # check the version after reading the payload,
        # so we can keep reading the next requests
        if version not in SUPPORTED_CLIENT_VERSIONS:
            raise ProtocolError(f"unsupported client version {version}")
        return Request(client_id, version, code, payload)

    def run(self) -> None:
        log.info("Connection from %s", self.addr)
        try:
            self.sock.settimeout(SOCKET_TIMEOUT_SEC)
            while True:
                try:
                    self.dispatch(self.read_request())
                except ProtocolError as e:
                    log.warning("%s: rejected request - %s", self.addr, e)
                    send_response(self.sock, e.response, e.payload)
                    if e.fatal:
                        break
        except ConnectionClosed:
            log.info("%s: disconnected", self.addr)
        except socket.timeout:
            log.info("%s: idle timeout - disconnected", self.addr)
        except OSError as e:
            log.info("%s: socket error - %s", self.addr, e)
        except Exception:
            # any other error - write it to the log, the server keeps running
            log.exception("%s: unexpected internal error", self.addr)
            try:
                send_response(self.sock, ResponseCode.GENERAL_ERROR)
            except OSError:
                pass
        finally:
            try:
                self.sock.close()
            except OSError:
                pass

    def dispatch(self, req: Request) -> None:
        # call the right function for the request code
        handlers = {
            RequestCode.REGISTER: self.handle_register,
            RequestCode.SEND_PUBLIC_KEY: self.handle_public_key,
            RequestCode.RECONNECT: self.handle_reconnect,
            RequestCode.SEND_FILE: self.handle_send_file,
            RequestCode.CRC_OK: self.handle_crc_ok,
            RequestCode.CRC_RETRY: self.handle_crc_retry,
            RequestCode.CRC_FAIL_ABORT: self.handle_crc_abort,
        }
        handler = handlers.get(req.code)
        if handler is None:
            raise ProtocolError(f"unsupported request code {req.code}")
        if req.code != RequestCode.REGISTER:
            self.registry.touch(req.client_id)          # LastSeen
        handler(req)

    def authenticate(self, req: Request) -> tuple[ClientRecord, str]:
        # check that the ID is registered and the name matches it
        name = parse_fixed_string(req.payload[:NAME_SIZE], "name")
        rec = self.registry.get(req.client_id)
        if rec is None:
            raise ProtocolError(f"unknown client id {req.client_id.hex()}")
        if rec.name != name:
            raise ProtocolError(
                f"name {name!r} does not match client id "
                f"{req.client_id.hex()}")
        return rec, name

    # 825 - register
    def handle_register(self, req: Request) -> None:
        # the ID in the header is not used here
        try:
            name = parse_fixed_string(req.payload, "name")
        except ProtocolError as e:
            raise ProtocolError(
                str(e), ResponseCode.REGISTER_FAILED) from None

        try:
            client_id = self.registry.register(name)
        except sqlite3.Error as e:
            log.error("%s: DB error during registration: %s", self.addr, e)
            raise ProtocolError(
                "database error", ResponseCode.REGISTER_FAILED) from None

        if client_id is None:
            log.info("%s: registration failed - name %r already exists",
                     self.addr, name)
            send_response(self.sock, ResponseCode.REGISTER_FAILED)
            return

        log.info("%s: registered %r as %s",
                 self.addr, name, client_id.hex())
        send_response(self.sock, ResponseCode.REGISTER_OK, client_id)

    # 826 - public key, we send back a new AES key
    def handle_public_key(self, req: Request) -> None:
        rec, name = self.authenticate(req)
        public_der = req.payload[NAME_SIZE:NAME_SIZE + PUBLIC_KEY_SIZE]
        public_key = load_client_public_key(public_der)

        aes_key = get_random_bytes(AES_KEY_SIZE)
        encrypted = encrypt_aes_key(public_key, aes_key)
        try:
            stored = self.registry.set_keys(rec.client_id, public_der,
                                            aes_key)
        except sqlite3.Error as e:
            raise ProtocolError(
                f"database error while storing keys: {e}") from None
        if not stored:
            raise ProtocolError("client vanished during key exchange")

        log.info("%s: public key accepted for %r, AES key sent",
                 self.addr, name)
        send_response(self.sock, ResponseCode.PUBLIC_KEY_RECEIVED,
                      rec.client_id + encrypted)

    # 827 - reconnect
    def handle_reconnect(self, req: Request) -> None:
        # if something fails we send 1606 with the ID,
        # and then the client registers again
        denied = {"response": ResponseCode.RECONNECT_DENIED,
                  "payload": req.client_id}
        try:
            rec, name = self.authenticate(req)
            if rec.public_key is None:
                raise ProtocolError(f"{name!r} has no stored public key")
            # check the key from the DB again
            public_key = load_client_public_key(rec.public_key)
        except ProtocolError as e:
            raise ProtocolError(f"reconnect denied: {e}", **denied) from None

        aes_key = get_random_bytes(AES_KEY_SIZE)    # new key every time
        encrypted = encrypt_aes_key(public_key, aes_key)
        try:
            stored = self.registry.set_aes_key(rec.client_id, aes_key)
        except sqlite3.Error as e:
            raise ProtocolError(
                f"database error during reconnect: {e}") from None
        if not stored:
            raise ProtocolError("client vanished during reconnect",
                                **denied)

        log.info("%s: %r reconnected, new AES key sent", self.addr, name)
        send_response(self.sock, ResponseCode.RECONNECT_OK,
                      rec.client_id + encrypted)

    # 828 - encrypted file, can be in a few packets
    def handle_send_file(self, req: Request) -> None:
        # an error in the middle of a file is fatal, because the client
        # keeps sending packets and we can't know where we are
        try:
            self._receive_packet(req)
        except ProtocolError as e:
            self.transfer = None
            raise ProtocolError(
                f"file transfer aborted: {e}", fatal=True) from None

    def _receive_packet(self, req: Request) -> None:
        content_size, orig_size, packet_num, total, raw_name = \
            SEND_FILE_PREFIX.unpack_from(req.payload)
        content = req.payload[SEND_FILE_PREFIX.size:]
        if not content or len(content) % AES_BLOCK_SIZE:
            raise ProtocolError(
                f"packet content of {len(content)} bytes is not a "
                f"positive multiple of {AES_BLOCK_SIZE}")
        file_name = validate_file_name(
            parse_fixed_string(raw_name, "file name"))

        if packet_num == 1:
            self._start_transfer(req.client_id, file_name, orig_size,
                                 total)
        t = self.transfer
        if t is None:
            raise ProtocolError(
                f"packet {packet_num} received without packet 1")
        # all the packets of a file must have the same details
        same_file = ((req.client_id, file_name, orig_size, total)
                     == (t.client_id, t.file_name, t.orig_size,
                         t.total_packets))
        if not same_file:
            raise ProtocolError("header fields changed during a transfer")
        # in the spec Content Size is the size of all the encrypted file.
        # we also accept the size of this packet only
        if content_size not in (t.expected_size, len(content)):
            raise ProtocolError(
                f"content size {content_size} matches neither the "
                f"encrypted file size {t.expected_size} nor this packet "
                f"({len(content)} bytes)")
        if packet_num != t.next_packet:
            raise ProtocolError(
                f"expected packet {t.next_packet}, got {packet_num}")
        if len(t.buffer) + len(content) > t.expected_size:
            raise ProtocolError("more ciphertext than the file size allows")

        t.buffer += content
        t.next_packet += 1
        if packet_num < total:
            return                       # not the last packet, no response
        if len(t.buffer) != t.expected_size:
            raise ProtocolError(
                f"got {len(t.buffer)} ciphertext bytes, "
                f"expected {t.expected_size}")
        self.transfer = None
        self._finish_transfer(t)

    def _start_transfer(self, client_id: bytes, file_name: str,
                        orig_size: int, total: int) -> None:
        # called on packet 1 - checks the details and starts a new file
        rec = self.registry.get(client_id)
        if rec is None or rec.aes_key is None:
            raise ProtocolError(
                "unknown client or no AES key (send 826/827 first)")
        if orig_size > MAX_FILE_SIZE:
            raise ProtocolError(
                f"file size {orig_size} exceeds limit {MAX_FILE_SIZE}")
        expected = (orig_size // AES_BLOCK_SIZE + 1) * AES_BLOCK_SIZE
        if not 1 <= total <= expected // AES_BLOCK_SIZE:
            raise ProtocolError(
                f"invalid total packets {total} for size {orig_size}")
        # a new file can start only after the last one got 900/902,
        # or if it is the same file sent again after 901
        p = self.pending
        resending_same = (p is not None and p.awaiting_resend
                          and p.client_id == client_id
                          and p.file_name == file_name)
        if p is not None and not resending_same:
            raise ProtocolError(
                f"previous file {p.file_name!r} awaits CRC confirmation")
        self.files.check_path(client_id, file_name)
        self.transfer = IncomingTransfer(client_id, file_name, orig_size,
                                         total, expected, rec.aes_key)
        log.info("%s: receiving %r (%d bytes, %d packet(s))",
                 self.addr, file_name, orig_size, total)

    def _finish_transfer(self, t: IncomingTransfer) -> None:
        # last packet - decrypt, save the file and send the CRC (1603)
        cipher = AES.new(t.aes_key, AES.MODE_CBC, iv=AES_IV)
        try:
            plain = unpad(cipher.decrypt(bytes(t.buffer)), AES_BLOCK_SIZE,
                          style="pkcs7")
        except ValueError:
            raise ProtocolError(
                "decryption failed (bad padding or wrong key)") from None
        finally:
            t.buffer = bytearray()               # free the memory
        if len(plain) != t.orig_size:
            raise ProtocolError(
                f"decrypted size {len(plain)} != declared {t.orig_size}")

        crc = compute_crc(plain)
        try:
            self.files.save(t.client_id, t.file_name, plain)
        except (OSError, sqlite3.Error) as e:
            raise ProtocolError(f"cannot store file: {e}") from None

        retries = self.pending.retries if self.pending is not None else 0
        self.pending = PendingFile(t.client_id, t.file_name, retries)
        log.info("%s: stored %r (%d bytes), cksum=%d",
                 self.addr, t.file_name, t.orig_size, crc)
        payload = CRC_RESPONSE.pack(t.client_id, t.expected_size,
                                    t.file_name.encode("ascii"), crc)
        send_response(self.sock, ResponseCode.FILE_RECEIVED_CRC, payload)

    # 900 / 901 / 902 - the answer of the client about the CRC
    def _crc_target(self, req: Request) -> PendingFile:
        # the name must be the file that waits for a CRC answer
        name = validate_file_name(parse_fixed_string(req.payload,
                                                     "file name"))
        p = self.pending
        matches = (p is not None and not p.awaiting_resend
                   and p.client_id == req.client_id
                   and p.file_name == name)
        if not matches:
            raise ProtocolError(
                f"no file {name!r} awaiting CRC confirmation")
        return p

    def handle_crc_ok(self, req: Request) -> None:
        p = self._crc_target(req)
        try:
            self.files.set_verified(p.client_id, p.file_name)
        except sqlite3.Error as e:
            raise ProtocolError(f"database error: {e}") from None
        self.pending = None
        log.info("%s: %r verified (CRC OK)", self.addr, p.file_name)
        send_response(self.sock, ResponseCode.MESSAGE_ACK, p.client_id)

    def handle_crc_retry(self, req: Request) -> None:
        p = self._crc_target(req)
        p.retries += 1
        if p.retries > MAX_CRC_RETRIES:
            self.pending = None
            self._discard(p)
            raise ProtocolError(
                f"more than {MAX_CRC_RETRIES} retries for {p.file_name!r}",
                fatal=True)
        p.awaiting_resend = True
        log.info("%s: CRC mismatch on %r, awaiting resend (%d/%d)",
                 self.addr, p.file_name, p.retries, MAX_CRC_RETRIES)
        # no response here, the client sends the file again with 828

    def handle_crc_abort(self, req: Request) -> None:
        p = self._crc_target(req)
        self.pending = None
        self._discard(p)
        log.info("%s: client gave up on %r after CRC failures - removed",
                 self.addr, p.file_name)
        send_response(self.sock, ResponseCode.MESSAGE_ACK, p.client_id)

    def _discard(self, p: PendingFile) -> None:
        try:
            self.files.remove(p.client_id, p.file_name)
        except (OSError, sqlite3.Error, ProtocolError) as e:
            log.warning("%s: failed to remove %r: %s",
                        self.addr, p.file_name, e)


# ===== server =====

# the main server - accepts connections and opens a thread for each one
class Server:

    def __init__(self, port: int) -> None:
        self.port = port
        self.db = Database(DB_FILE)
        self.registry = ClientRegistry(self.db)
        self.files = FileStore(self.db, STORAGE_ROOT)
        # limits how many clients can be connected together
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT_CLIENTS)

    def _make_listener(self) -> socket.socket:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            # windows: another program can't use our port
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((LISTEN_HOST, self.port))
        srv.listen(LISTEN_BACKLOG)
        srv.settimeout(ACCEPT_POLL_SEC)
        return srv

    def _serve_client(self, conn: socket.socket, addr: tuple) -> None:
        try:
            ClientSession(conn, addr, self.registry, self.files).run()
        finally:
            self._slots.release()

    def serve_forever(self) -> None:
        with self._make_listener() as srv:
            log.info("Server v%d listening on port %d",
                     SERVER_VERSION, self.port)
            while True:
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
                except OSError as e:
                    log.warning("accept() failed: %s", e)
                    continue

                if not self._slots.acquire(blocking=False):
                    log.warning("Too many clients - refusing %s:%s",
                                addr[0], addr[1])
                    conn.close()
                    continue
                worker = threading.Thread(
                    target=self._serve_client, args=(conn, addr),
                    name=f"client-{addr[0]}:{addr[1]}", daemon=True)
                try:
                    worker.start()
                except RuntimeError as e:        # can't open a new thread
                    log.error("Failed to start thread: %s", e)
                    self._slots.release()
                    conn.close()


def main() -> int:
    # read the port, open the DB and start the server
    port = read_port()
    try:
        server = Server(port)
    except sqlite3.Error as e:
        log.critical("Cannot open database '%s': %s", DB_FILE, e)
        return 1
    except OSError as e:
        log.critical("Cannot create storage directory '%s': %s",
                     STORAGE_ROOT, e)
        return 1
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("Shutting down (Ctrl+C)")
    except OSError as e:
        log.critical("Cannot listen on port %d: %s", port, e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
