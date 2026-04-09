"""
╔══════════════════════════════════════════════════════════════════════════════╗
║          SDN (Software-Defined Networking) CONTROLLER SYSTEM                 ║
║          Advanced 4-Layer Architecture with Cyber Defense                    ║
║          Version: 3.7.1-CLASSIFIED | Architecture: MAPE-K Loop               ║
╚══════════════════════════════════════════════════════════════════════════════╝

LAYER ARCHITECTURE:
  ┌─────────────────────────────────────────────────────────┐
  │  L4: APPLICATION LAYER     (Policy & Intent Engine)     │
  │  L3: CONTROL PLANE         (SDN Controller Core)        │
  │  L2: COMMUNICATION LAYER   (Protocol Multiplexer)       │
  │  L1: DATA PLANE            (Agent & Flow Engine)        │
  └─────────────────────────────────────────────────────────┘
"""

import asyncio
import hashlib
import hmac
import json
import logging
import math
import os
import queue
import random
import re
import secrets
import socket
import struct
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
import ipaddress
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend
import ssl
import uuid


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 0: CONSTANTS, ENUMERATIONS & GLOBAL CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════════

VERSION = "3.7.1"
CONTROLLER_ID = f"SDN-CTRL-{uuid.uuid4().hex[:8].upper()}"

logging.basicConfig(
    level=logging.DEBUG,
    format='[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger("SDN-CONTROLLER")


class NodeState(Enum):
    ONLINE        = auto()  
    DEGRADED      = auto()   
    SUSPICIOUS    = auto()  
    ISOLATED      = auto()  
    BLACKHOLED    = auto()   
    OFFLINE       = auto()  

class ProtocolType(Enum):
    GRPC_TLS13    = "grpc_tls13"       
    MQTT_SECURE   = "mqtt_secure"      
    WEBSOCKET_ENC = "websocket_enc"   
    HTTP3_QUIC    = "http3_quic"       
    ICMP_TUNNEL   = "icmp_tunnel"     

class EncryptionAlgorithm(Enum):
    AES_256_GCM   = "aes_256_gcm"
    CHACHA20_POLY = "chacha20_poly1305"
    AES_128_GCM   = "aes_128_gcm"
    XCHACHA20     = "xchacha20_poly1305"

class RiskLevel(Enum):
    SAFE          = (0.0,   0.3)    # R < 0.3
    LOW           = (0.3,   0.6)    # 0.3 ≤ R < 0.6
    MEDIUM        = (0.6,   1.0)    # 0.6 ≤ R < 1.0
    HIGH          = (1.0,   2.0)    # 1.0 ≤ R < 2.0
    CRITICAL      = (2.0,   5.0)    # 2.0 ≤ R < 5.0
    CATASTROPHIC  = (5.0, float('inf'))  # R ≥ 5.0

    def __init__(self, low: float, high: float):
        self.low = low
        self.high = high

    @classmethod
    def from_score(cls, score: float) -> 'RiskLevel':
        for level in cls:
            if level.low <= score < level.high:
                return level
        return cls.CATASTROPHIC


class AttackPattern(Enum):

@dataclass
class FlowEntry:
  
    flow_id:          str
    src_ip:           str
    dst_ip:           str
    src_port:         int
    dst_port:         int
    protocol:         str
    priority:         int
    action:           str           
    vlan_id:          Optional[int]
    bandwidth_limit:  float       
    packet_count:     int = 0
    byte_count:       int = 0
    created_at:       float = field(default_factory=time.time)
    last_matched:     float = field(default_factory=time.time)
    timeout:          int = 300    
    is_active:        bool = True

    def is_expired(self) -> bool:
        return (time.time() - self.last_matched) > self.timeout
    def match(self, src_ip: str, dst_ip: str, protocol: str) -> bool:
        src_match = (self.src_ip == '*' or self.src_ip == src_ip)
        dst_match = (self.dst_ip == '*' or self.dst_ip == dst_ip)
        proto_match = (self.protocol == '*' or self.protocol == protocol)
        return src_match and dst_match and proto_match


@dataclass
class TrafficSample:
    node_id:          str
    timestamp:        float
    packets_per_sec:  float
    bytes_per_sec:    float
    packet_error_rate: float       
    authorized_level: float       
    src_ip_histogram: Dict[str, int] = field(default_factory=dict)
    protocol_dist:    Dict[str, float] = field(default_factory=dict)
    latency_ms:       float = 0.0
    jitter_ms:        float = 0.0
    connection_count: int = 0
    syn_count:        int = 0     
    icmp_count:       int = 0
    dns_query_rate:   float = 0.0

    def compute_risk_score(self) -> float:
        if self.authorized_level <= 0:
            return float('inf')

        traffic_mbps = (self.bytes_per_sec * 8) / 1_000_000
        base_risk = (traffic_mbps * max(self.packet_error_rate, 0.001)) / self.authorized_level

        if self.connection_count > 0:
            syn_ratio = self.syn_count / max(self.connection_count, 1)
            syn_penalty = math.exp(syn_ratio * 2) - 1 if syn_ratio > 0.7 else 0
        else:
            syn_penalty = 0
    
        dns_penalty = math.log1p(self.dns_query_rate / 1000) if self.dns_query_rate > 500 else 0

        icmp_penalty = (self.icmp_count / max(self.packets_per_sec, 1)) * 0.5 \
                       if self.packets_per_sec > 0 else 0

        total_risk = base_risk + syn_penalty + dns_penalty + icmp_penalty
        return round(total_risk, 4)


@dataclass
class NetworkNode:
    node_id:          str
    ip_address:       str
    mac_address:      str
    hostname:         str
    node_type:        str          
    state:            NodeState = NodeState.ONLINE
    vlan_id:          int = 1
    authorized_bw:    float = 100.0 # Mbps
    encryption_algo:  EncryptionAlgorithm = EncryptionAlgorithm.AES_256_GCM
    current_protocol: ProtocolType = ProtocolType.GRPC_TLS13
    public_key:       Optional[bytes] = None
    digital_signature: Optional[str] = None
    risk_score:       float = 0.0
    risk_history:     List[float] = field(default_factory=list)
    flow_table:       List[FlowEntry] = field(default_factory=list)
    last_heartbeat:   float = field(default_factory=time.time)
    port_knock_seq:   List[int] = field(default_factory=list)
    management_port:  int = 0       # 0 = closed (port knocking required)
    sandbox_vlan:     Optional[int] = None
    commands_recv:    List[str] = field(default_factory=list)
    anomaly_count:    int = 0
    token_bucket:     Optional['TokenBucket'] = None
    tags:             Set[str] = field(default_factory=set)

    def update_risk(self, score: float):
        self.risk_score = score
        self.risk_history.append(score)
        if len(self.risk_history) > 1000:
            self.risk_history.pop(0)

    def get_risk_trend(self) -> float:
        if len(self.risk_history) < 5:
            return 0.0
        recent = self.risk_history[-5:]
        deltas = [recent[i+1] - recent[i] for i in range(len(recent)-1)]
        return sum(deltas) / len(deltas)


@dataclass
class SecurityEvent:
    event_id:     str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp:    float = field(default_factory=time.time)
    severity:     str = "INFO"      # INFO, WARNING, ALERT, CRITICAL
    event_type:   str = ""
    source_node:  str = ""
    details:      Dict[str, Any] = field(default_factory=dict)
    action_taken: str = ""
    resolved:     bool = False

class TokenBucket:
    def __init__(self, rate: float, capacity: float, burst_multiplier: float = 1.5):
        self.rate = rate
        self.capacity = capacity
        self.burst_capacity = capacity * burst_multiplier
        self.tokens = capacity
        self.last_refill = time.monotonic()
        self._lock = threading.Lock()
        self.total_allowed = 0
        self.total_dropped = 0
        self.stats_window = deque(maxlen=100)

    def _refill(self):
        now = time.monotonic()
        elapsed = now - self.last_refill
        new_tokens = elapsed * self.rate
        self.tokens = min(self.capacity, self.tokens + new_tokens)
        self.last_refill = now

    def consume(self, cost: float = 1.0) -> bool:
        with self._lock:
            self._refill()
            if self.tokens >= cost:
                self.tokens -= cost
                self.total_allowed += 1
                self.stats_window.append(('allow', time.monotonic()))
                return True
            else:
                self.total_dropped += 1
                self.stats_window.append(('drop', time.monotonic()))
                return False

    def peek_tokens(self) -> float:
        with self._lock:
            self._refill()
            return self.tokens

    def get_utilization(self) -> float:
        return 1.0 - (self.tokens / self.capacity)

    def get_drop_rate(self) -> float:
        """Tỷ lệ drop trong cửa sổ gần đây"""
        if not self.stats_window:
            return 0.0
        drops = sum(1 for action, _ in self.stats_window if action == 'drop')
        return drops / len(self.stats_window)

    def adjust_rate(self, new_rate: float):
        with self._lock:
            old_rate = self.rate
            self.rate = max(0.1, min(new_rate, self.rate * 10))
            logger.info(f"TokenBucket: rate adjusted {old_rate:.2f} → {self.rate:.2f}")


class LeakyBucket:
    def __init__(self, leak_rate: float, capacity: int) -> None:
        self.leak_rate = leak_rate  # gói/giây
        self.capacity = capacity
        self.queue: deque = deque()
        self.last_leak = time.monotonic()
        self._lock = threading.Lock()
        self.dropped = 0
        self.processed = 0

    def add_packet(self, packet: Any) -> bool:
        with self._lock:
            self._do_leak()
            if len(self.queue) < self.capacity:
                self.queue.append((packet, time.monotonic()))
                return True
            else:
                self.dropped += 1
                return False

    def _do_leak(self):
        now = time.monotonic()
        elapsed = now - self.last_leak
        packets_to_leak = int(elapsed * self.leak_rate)
        for _ in range(packets_to_leak):
            if self.queue:
                self.queue.popleft()
                self.processed += 1
            else:
                break
        self.last_leak = now

    def get_queue_fill(self) -> float:
        return len(self.queue) / self.capacity

class EncryptionEngine:
    def __init__(self):
        self._keys: Dict[str, Dict[str, bytes]] = {} 
        self._nonce_counters: Dict[str, int] = defaultdict(int)
        self._key_rotation_count: Dict[str, int] = defaultdict(int)
        self._rotation_log: List[Dict] = []
        self._lock = threading.Lock()
        self._private_key = ec.generate_private_key(ec.SECP384R1(), default_backend())
        self._public_key = self._private_key.public_key()

    def get_controller_public_key(self) -> bytes:
        return self._public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def establish_session_key(self, node_id: str, peer_public_key_pem: bytes,
                               algo: EncryptionAlgorithm = EncryptionAlgorithm.AES_256_GCM):
        """Trao đổi khóa ECDH và thiết lập session key"""
        peer_key = serialization.load_pem_public_key(peer_public_key_pem, default_backend())
        shared_secret = self._private_key.exchange(ec.ECDH(), peer_key)

        key_length = 32  
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=key_length,
            salt=os.urandom(16),
            info=f"sdn-session-{node_id}".encode(),
            backend=default_backend()
        ).derive(shared_secret)

        with self._lock:
            if node_id not in self._keys:
                self._keys[node_id] = {}
            self._keys[node_id][algo.value] = derived
            self._key_rotation_count[node_id] += 1

        logger.debug(f"[CRYPTO] Session key established for {node_id} using {algo.value}")

    def encrypt(self, node_id: str, plaintext: bytes,
                algo: EncryptionAlgorithm = EncryptionAlgorithm.AES_256_GCM,
                associated_data: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        with self._lock:
            key = self._keys.get(node_id, {}).get(algo.value)
            if not key:
                key = os.urandom(32)
                if node_id not in self._keys:
                    self._keys[node_id] = {}
                self._keys[node_id][algo.value] = key

            nonce_counter = self._nonce_counters[f"{node_id}:{algo.value}"]
            self._nonce_counters[f"{node_id}:{algo.value}"] += 1

        if algo == EncryptionAlgorithm.AES_256_GCM or algo == EncryptionAlgorithm.AES_128_GCM:
            nonce = struct.pack('>Q4x', nonce_counter)  # 12 bytes
            cipher = AESGCM(key)
            ciphertext = cipher.encrypt(nonce, plaintext, associated_data)
        elif algo in (EncryptionAlgorithm.CHACHA20_POLY, EncryptionAlgorithm.XCHACHA20):
            nonce = struct.pack('>Q4x', nonce_counter)  # 12 bytes
            cipher = ChaCha20Poly1305(key)
            ciphertext = cipher.encrypt(nonce, plaintext, associated_data)
        else:
            raise ValueError(f"Unsupported algorithm: {algo}")

        return ciphertext, nonce

    def decrypt(self, node_id: str, ciphertext: bytes, nonce: bytes,
                algo: EncryptionAlgorithm = EncryptionAlgorithm.AES_256_GCM,
                associated_data: Optional[bytes] = None) -> Optional[bytes]:
        with self._lock:
            key = self._keys.get(node_id, {}).get(algo.value)
        if not key:
            return None
        try:
            if algo in (EncryptionAlgorithm.AES_256_GCM, EncryptionAlgorithm.AES_128_GCM):
                cipher = AESGCM(key)
            else:
                cipher = ChaCha20Poly1305(key)
            return cipher.decrypt(nonce, ciphertext, associated_data)
        except Exception as e:
            logger.warning(f"[CRYPTO] Decryption failed for {node_id}: {e}")
            return None

    def rotate_key(self, node_id: str, new_algo: EncryptionAlgorithm,
                   reason: str = "scheduled"):
        new_key = os.urandom(32)
        with self._lock:
            if node_id not in self._keys:
                self._keys[node_id] = {}
            old_algos = list(self._keys[node_id].keys())
            self._keys[node_id][new_algo.value] = new_key
            self._key_rotation_count[node_id] += 1

        rotation_event = {
            "timestamp":    time.time(),
            "node_id":      node_id,
            "old_algos":    old_algos,
            "new_algo":     new_algo.value,
            "reason":       reason,
            "rotation_num": self._key_rotation_count[node_id]
        }
        self._rotation_log.append(rotation_event)
        logger.warning(f"[CRYPTO] Key rotation #{self._key_rotation_count[node_id]} "
                       f"for {node_id}: {old_algos} → {new_algo.value} (reason: {reason})")
        return new_key

    def get_rotation_stats(self) -> Dict[str, Any]:
        return {
            "total_nodes": len(self._keys),
            "total_rotations": sum(self._key_rotation_count.values()),
            "recent_rotations": self._rotation_log[-10:]
        }

class PortKnockingEngine:

    KNOCK_TIMEOUT = 30.0      
    SESSION_DURATION = 300.0    
    MAX_FAILED_ATTEMPTS = 3     

    def __init__(self, secret_key: bytes):
        self.secret_key = secret_key
        self._sequences: Dict[str, List[Tuple[int, float]]] = defaultdict(list)  
        self._open_sessions: Dict[str, float] = {}     
        self._blacklist: Dict[str, float] = {}        
        self._failed_attempts: Dict[str, int] = defaultdict(int)
        self._used_nonces: Set[str] = set()            
        self._lock = threading.Lock()
        self._knock_patterns: Dict[str, List[int]] = {}  
        self._default_sequence = self._generate_sequence()
        logger.info(f"[PORTKNOCK] Default knock sequence: {self._default_sequence}")

    def _generate_sequence(self, length: int = 6) -> List[int]:
        return [random.randint(1024, 65535) for _ in range(length)]

    def _generate_totp_sequence(self, client_id: str, window: int = 30) -> List[int]:
        time_slot = int(time.time() // window)
        hmac_key = hmac.new(
            self.secret_key,
            f"{client_id}:{time_slot}".encode(),
            hashlib.sha256
        ).digest()
        ports = []
        for i in range(0, 12, 2):
            port = struct.unpack('>H', hmac_key[i:i+2])[0]
            port = (port % 62000) + 1024  
            ports.append(port)
        return ports

    def register_knock(self, src_ip: str, port: int, timestamp: float = None) -> str:
        if timestamp is None:
            timestamp = time.time()

        with self._lock:
            # Kiểm tra blacklist
            if src_ip in self._blacklist:
                if time.time() < self._blacklist[src_ip]:
                    return "BLACKLISTED"
                else:
                    del self._blacklist[src_ip]
            self._sequences[src_ip] = [
                (p, t) for p, t in self._sequences[src_ip]
                if (timestamp - t) < self.KNOCK_TIMEOUT
            ]

            self._sequences[src_ip].append((port, timestamp))
            current_seq = [p for p, _ in self._sequences[src_ip]]

            # Kiểm tra khớp với default sequence
            if self._check_sequence_match(current_seq, self._default_sequence):
                self._open_sessions[src_ip] = time.time() + self.SESSION_DURATION
                self._sequences[src_ip] = []
                self._failed_attempts[src_ip] = 0
                logger.info(f"[PORTKNOCK] ✓ Access GRANTED to {src_ip} "
                            f"(session until {self._open_sessions[src_ip]:.0f})")
                return "GRANTED"

            # Kiểm tra nếu sequence sai (failed attempt)
            if len(current_seq) >= len(self._default_sequence):
                self._failed_attempts[src_ip] += 1
                self._sequences[src_ip] = []
                if self._failed_attempts[src_ip] >= self.MAX_FAILED_ATTEMPTS:
                    self._blacklist[src_ip] = time.time() + 3600  # 1 giờ
                    logger.warning(f"[PORTKNOCK] ✗ {src_ip} BLACKLISTED after "
                                   f"{self.MAX_FAILED_ATTEMPTS} failed attempts")
                    return "BLACKLISTED"
                return "FAILED"

            return "PENDING"

    def _check_sequence_match(self, actual: List[int], expected: List[int]) -> bool:
        if len(actual) < len(expected):
            return False
        tail = actual[-len(expected):]
        return all(abs(a - e) <= 2 for a, e in zip(tail, expected))

    def is_access_granted(self, src_ip: str) -> bool:
        with self._lock:
            expiry = self._open_sessions.get(src_ip, 0)
            return time.time() < expiry

    def spa_authorize(self, src_ip: str, spa_packet: bytes, nonce: str) -> bool:
        """
        Single Packet Authorization (SPA).
        Xác thực cao cấp hơn port knocking thông thường.
        """
        if nonce in self._used_nonces:
            logger.warning(f"[SPA] Replay attack detected from {src_ip}: nonce reused")
            return False

        expected_hmac = hmac.new(
            self.secret_key,
            f"{src_ip}:{nonce}".encode(),
            hashlib.sha256
        ).digest()

        if hmac.compare_digest(spa_packet[:32], expected_hmac):
            self._used_nonces.add(nonce)
            with self._lock:
                self._open_sessions[src_ip] = time.time() + self.SESSION_DURATION
            return True
        return False

    def revoke_access(self, src_ip: str):
        with self._lock:
            self._open_sessions.pop(src_ip, None)

    def rotate_sequence(self):
        old = self._default_sequence[:]
        self._default_sequence = self._generate_sequence()
        logger.warning(f"[PORTKNOCK] Sequence rotated: {old} → {self._default_sequence}")


class ProtocolMultiplexer:
    PROTOCOL_PRIORITY = [
        ProtocolType.GRPC_TLS13,
        ProtocolType.MQTT_SECURE,
        ProtocolType.WEBSOCKET_ENC,
        ProtocolType.HTTP3_QUIC,
        ProtocolType.ICMP_TUNNEL,
    ]

    LATENCY_THRESHOLD = {
        ProtocolType.GRPC_TLS13:    50.0,   
        ProtocolType.MQTT_SECURE:   200.0,
        ProtocolType.WEBSOCKET_ENC: 150.0,
        ProtocolType.HTTP3_QUIC:    100.0,
        ProtocolType.ICMP_TUNNEL:   500.0,  
    }

    LOSS_THRESHOLD = {
        ProtocolType.GRPC_TLS13:    0.01,  
        ProtocolType.MQTT_SECURE:   0.05,
        ProtocolType.WEBSOCKET_ENC: 0.03,
        ProtocolType.HTTP3_QUIC:    0.02,
        ProtocolType.ICMP_TUNNEL:   0.15,   
    }

    def __init__(self, encryption_engine: EncryptionEngine):
        self.enc = encryption_engine
        self._active_protocol: ProtocolType = ProtocolType.GRPC_TLS13
        self._protocol_stats: Dict[str, Dict] = {
            p.value: {
                "latency_samples": deque(maxlen=50),
                "loss_rate":       0.0,
                "success_count":   0,
                "failure_count":   0,
                "active":          True,
                "last_failure":    None
            } for p in ProtocolType
        }
        self._switch_history: List[Dict] = []
        self._lock = threading.Lock()

    def get_active_protocol(self) -> ProtocolType:
        return self._active_protocol

    def record_success(self, protocol: ProtocolType, latency_ms: float):
        with self._lock:
            stats = self._protocol_stats[protocol.value]
            stats["latency_samples"].append(latency_ms)
            stats["success_count"] += 1

    def record_failure(self, protocol: ProtocolType):
        with self._lock:
            stats = self._protocol_stats[protocol.value]
            stats["failure_count"] += 1
            stats["last_failure"] = time.time()
            total = stats["success_count"] + stats["failure_count"]
            stats["loss_rate"] = stats["failure_count"] / max(total, 1)

    def get_avg_latency(self, protocol: ProtocolType) -> float:
        stats = self._protocol_stats[protocol.value]
        samples = stats["latency_samples"]
        if not samples:
            return 0.0
        return sum(samples) / len(samples)

    def should_failover(self, protocol: ProtocolType) -> bool:
        """Kiểm tra xem có cần failover không"""
        stats = self._protocol_stats[protocol.value]
        avg_latency = self.get_avg_latency(protocol)
        loss = stats["loss_rate"]

        lat_thresh = self.LATENCY_THRESHOLD[protocol]
        loss_thresh = self.LOSS_THRESHOLD[protocol]

        if avg_latency > lat_thresh and avg_latency > 0:
            logger.warning(f"[PROTO] High latency on {protocol.value}: "
                           f"{avg_latency:.1f}ms > {lat_thresh}ms")
            return True
        if loss > loss_thresh:
            logger.warning(f"[PROTO] High loss on {protocol.value}: "
                           f"{loss*100:.1f}% > {loss_thresh*100:.1f}%")
            return True
        return False

    def perform_failover(self, current: ProtocolType, reason: str) -> Optional[ProtocolType]:
        """Thực hiện failover sang giao thức tiếp theo"""
        idx = self.PROTOCOL_PRIORITY.index(current)
        for next_proto in self.PROTOCOL_PRIORITY[idx+1:]:
            stats = self._protocol_stats[next_proto.value]
            if stats["active"] and stats["loss_rate"] < 0.5:
                old = self._active_protocol
                self._active_protocol = next_proto
                event = {
                    "timestamp": time.time(),
                    "from":      old.value,
                    "to":        next_proto.value,
                    "reason":    reason
                }
                self._switch_history.append(event)
                logger.warning(f"[PROTO] FAILOVER: {old.value} → {next_proto.value} "
                                f"(reason: {reason})")
                return next_proto
        logger.critical("[PROTO] ALL PROTOCOLS FAILED - Last resort: ICMP tunnel")
        return ProtocolType.ICMP_TUNNEL

    def encode_icmp_command(self, command: bytes, seq_num: int) -> bytes:
        ICMP_MAGIC = b'\xDE\xAD\xC0\xDE'
        max_payload = 44
        truncated = command[:max_payload]
        padding = bytes(max_payload - len(truncated))
        payload = ICMP_MAGIC + struct.pack('>II', seq_num, len(truncated)) + truncated + padding
        return payload

    def decode_icmp_command(self, payload: bytes) -> Optional[bytes]:
        """Giải mã lệnh từ ICMP payload"""
        ICMP_MAGIC = b'\xDE\xAD\xC0\xDE'
        if len(payload) < 56 or payload[:4] != ICMP_MAGIC:
            return None
        seq_num, data_len = struct.unpack('>II', payload[4:12])
        data = payload[12:12+data_len]
        return data

    def get_protocol_health_report(self) -> Dict:
        report = {}
        for proto, stats in self._protocol_stats.items():
            report[proto] = {
                "avg_latency_ms": self.get_avg_latency(ProtocolType(proto)),
                "loss_rate":      f"{stats['loss_rate']*100:.2f}%",
                "success":        stats["success_count"],
                "failures":       stats["failure_count"],
                "status":         "active" if stats["active"] else "disabled"
            }
        return report

class RiskScoringEngine:
    ISOLATION_THRESHOLD = 1.0       
    BLACKHOLE_THRESHOLD = 3.0      
    SUSPICIOUS_THRESHOLD = 0.6      

    def __init__(self):
        self._baselines: Dict[str, Dict] = {}      
        self._ewma: Dict[str, float] = {}           
        self._ewma_alpha = 0.2
        self._anomaly_windows: Dict[str, deque] = {}
        self._lock = threading.Lock()

    def establish_baseline(self, node_id: str, samples: List[TrafficSample]):
        if not samples:
            return
        scores = [s.compute_risk_score() for s in samples]
        bw_values = [(s.bytes_per_sec * 8) / 1e6 for s in samples]
        pps_values = [s.packets_per_sec for s in samples]

        with self._lock:
            self._baselines[node_id] = {
                "risk_mean":   sum(scores) / len(scores),
                "risk_std":    self._std(scores),
                "bw_mean":     sum(bw_values) / len(bw_values),
                "bw_std":      self._std(bw_values),
                "pps_mean":    sum(pps_values) / len(pps_values),
                "pps_std":     self._std(pps_values),
                "sample_size": len(samples),
                "established": time.time()
            }
            self._ewma[node_id] = self._baselines[node_id]["risk_mean"]
            logger.info(f"[RISK] Baseline established for {node_id}: "
                        f"mean={self._baselines[node_id]['risk_mean']:.3f}, "
                        f"std={self._baselines[node_id]['risk_std']:.3f}")

    def _std(self, values: List[float]) -> float:
        if len(values) < 2:
            return 1.0
        mean = sum(values) / len(values)
        variance = sum((x - mean) ** 2 for x in values) / len(values)
        return math.sqrt(variance) or 1.0

    def update_ewma(self, node_id: str, current_risk: float) -> float:
        """Cập nhật Exponential Weighted Moving Average"""
        with self._lock:
            if node_id not in self._ewma:
                self._ewma[node_id] = current_risk
            else:
                alpha = self._ewma_alpha
                self._ewma[node_id] = alpha * current_risk + (1 - alpha) * self._ewma[node_id]
            return self._ewma[node_id]

    def compute_z_score(self, node_id: str, current_risk: float) -> float:
        with self._lock:
            baseline = self._baselines.get(node_id)
        if not baseline:
            return 0.0
        z = (current_risk - baseline["risk_mean"]) / baseline["risk_std"]
        return z

    def detect_exponential_growth(self, node_id: str, risk_history: List[float]) -> bool:
        if len(risk_history) < 5:
            return False
        recent = risk_history[-10:]
        valid = [r for r in recent if r > 0]
        if len(valid) < 3:
            return False

        log_vals = [math.log(v) for v in valid]
        n = len(log_vals)
        x = list(range(n))
        x_mean = sum(x) / n
        y_mean = sum(log_vals) / n

        numerator = sum((xi - x_mean) * (yi - y_mean) for xi, yi in zip(x, log_vals))
        denominator = sum((xi - x_mean) ** 2 for xi in x)

        if denominator == 0:
            return False

        slope = numerator / denominator
        return slope > 0.15

    def assess(self, node: NetworkNode, sample: TrafficSample) -> Tuple[float, RiskLevel, List[str]]:
        findings = []

        base_risk = sample.compute_risk_score()
        z_score = self.compute_z_score(node.node_id, base_risk)
        if abs(z_score) > 3.0:
            findings.append(f"Statistical anomaly: Z-score={z_score:.2f} (>3σ)")

        smoothed = self.update_ewma(node.node_id, base_risk)

        if self.detect_exponential_growth(node.node_id, node.risk_history + [base_risk]):
            findings.append("Exponential traffic growth detected (DDoS pattern)")
            base_risk *= 1.5  # Tăng risk score 50%

        tcp_ratio = sample.protocol_dist.get('tcp', 0)
        udp_ratio = sample.protocol_dist.get('udp', 0)
        if udp_ratio > 0.8:
            findings.append(f"High UDP ratio: {udp_ratio*100:.1f}% (UDP flood indicator)")
            base_risk += 0.5

        if sample.connection_count > 0:
            syn_ratio = sample.syn_count / sample.connection_count
            if syn_ratio > 0.8:
                findings.append(f"SYN flood detected: {syn_ratio*100:.1f}% SYN ratio")
                base_risk += 1.0

        unique_ips = len(sample.src_ip_histogram)
        if unique_ips > 500:
            findings.append(f"High source IP diversity: {unique_ips} unique IPs (botnet indicator)")
            base_risk += math.log(unique_ips / 100)

        if sample.dns_query_rate > 1000:
            findings.append(f"Possible DNS amplification: {sample.dns_query_rate:.0f} q/s")

        final_score = (base_risk * 0.6 + smoothed * 0.4)
        level = RiskLevel.from_score(final_score)

        return final_score, level, findings


class DDoSDefenseEngine:
    VOLUMETRIC_THRESHOLD = 100_000   
    SYN_FLOOD_THRESHOLD  = 10_000     
    ICMP_FLOOD_THRESHOLD = 5_000     
    DNS_AMP_THRESHOLD    = 1_000    
    BLACKHOLE_DURATION   = 3600       
    WHITELIST_BYPASS     = True       

    def __init__(self):
        self._ip_reputation: Dict[str, float] = {}    
        self._ip_pps_history: Dict[str, deque] = {}   
        self._blackhole_routes: Dict[str, float] = {}  
        self._whitelist: Set[str] = set()
        self._challenge_pending: Dict[str, Any] = {}
        self._rate_limiters: Dict[str, TokenBucket] = {} 
        self._attack_events: List[SecurityEvent] = []
        self._lock = threading.Lock()
        self._dynamic_thresholds: Dict[str, float] = {
            'pps':  self.VOLUMETRIC_THRESHOLD,
            'syn':  self.SYN_FLOOD_THRESHOLD,
            'icmp': self.ICMP_FLOOD_THRESHOLD,
            'dns':  self.DNS_AMP_THRESHOLD
        }

    def add_to_whitelist(self, ip: str):
        self._whitelist.add(ip)
        logger.info(f"[DDOS] Added {ip} to whitelist")

    def is_blackholed(self, ip: str) -> bool:
        expiry = self._blackhole_routes.get(ip, 0)
        return time.time() < expiry

    def blackhole_ip(self, ip: str, reason: str, duration: int = None):
        """Đẩy IP vào blackhole routing"""
        if ip in self._whitelist:
            logger.warning(f"[DDOS] Whitelist bypass: {ip} NOT blackholed despite {reason}")
            return

        duration = duration or self.BLACKHOLE_DURATION
        with self._lock:
            self._blackhole_routes[ip] = time.time() + duration
            self._ip_reputation[ip] = 0.0

        event = SecurityEvent(
            severity="CRITICAL",
            event_type="BLACKHOLE_ROUTING",
            source_node=ip,
            details={"reason": reason, "duration_s": duration},
            action_taken=f"Blackhole route installed for {duration}s"
        )
        self._attack_events.append(event)
        logger.critical(f"[DDOS] ☠ BLACKHOLE: {ip} → reason: {reason}, duration: {duration}s")

    def analyze_traffic_pattern(self, src_ip: str, sample: TrafficSample) -> Optional[AttackPattern]:
        """
        Phân tích mẫu lưu lượng để phát hiện kiểu tấn công.
        Sử dụng Exponential Moving Average để tracking.
        """
        with self._lock:
            if src_ip not in self._ip_pps_history:
                self._ip_pps_history[src_ip] = deque(maxlen=60)
            self._ip_pps_history[src_ip].append(sample.packets_per_sec)

        pps_history = list(self._ip_pps_history[src_ip])

        if len(pps_history) >= 5:
            recent_avg = sum(pps_history[-5:]) / 5
            older_avg = sum(pps_history[:5]) / 5 if len(pps_history) >= 10 else recent_avg

            if older_avg > 0 and recent_avg / older_avg > 10:  # Tăng 10x
                if sample.syn_count > self._dynamic_thresholds['syn']:
                    return AttackPattern.DDOS_PROTOCOL
                return AttackPattern.DDOS_VOLUMETRIC

        if sample.syn_count > self._dynamic_thresholds['syn']:
            return AttackPattern.DDOS_PROTOCOL

        # ICMP Flood
        if sample.icmp_count > self._dynamic_thresholds['icmp']:
            return AttackPattern.DDOS_VOLUMETRIC

        # DNS Amplification
        if sample.dns_query_rate > self._dynamic_thresholds['dns']:
            return AttackPattern.AMPLIFICATION

        # Port scan (many unique ports, low pps)
        if sample.packets_per_sec < 100 and len(sample.src_ip_histogram) > 100:
            return AttackPattern.PORT_SCAN

        return None

    def adaptive_rate_limit(self, src_ip: str, pps: float) -> Tuple[bool, float]:
        if src_ip in self._whitelist:
            return True, pps

        if self.is_blackholed(src_ip):
            return False, 0.0

        with self._lock:
            if src_ip not in self._rate_limiters:
                self._rate_limiters[src_ip] = TokenBucket(10000, 50000)

            tb = self._rate_limiters[src_ip]

        allowed = tb.consume(pps / 1000)  

        if tb.get_drop_rate() > 0.3:
            new_rate = tb.rate * 0.5
            tb.adjust_rate(new_rate)
            logger.warning(f"[DDOS] Adaptive rate-limit applied to {src_ip}: "
                           f"new rate {new_rate:.0f}")
            return allowed, new_rate

        return allowed, tb.rate

    def get_top_talkers(self, n: int = 10) -> List[Tuple[str, float]]:
        averages = {}
        for ip, history in self._ip_pps_history.items():
            if history:
                averages[ip] = sum(history) / len(history)
        sorted_ips = sorted(averages.items(), key=lambda x: x[1], reverse=True)
        return sorted_ips[:n]

    def get_defense_summary(self) -> Dict:
        return {
            "blackholed_ips":   len(self._blackhole_routes),
            "whitelisted_ips":  len(self._whitelist),
            "rate_limited_ips": len(self._rate_limiters),
            "total_events":     len(self._attack_events),
            "recent_attacks":   [e.event_type for e in self._attack_events[-5:]],
            "thresholds":       self._dynamic_thresholds
        }


class FlowTableManager:
    SANDBOX_VLAN_START = 4000  
    MGMT_VLAN = 100
    DEFAULT_VLAN = 1

    def __init__(self):
        self._flow_tables: Dict[str, List[FlowEntry]] = defaultdict(list)
        self._vlan_assignments: Dict[str, int] = {}   
        self._sandbox_vlans: Set[int] = set()
        self._next_sandbox_vlan = self.SANDBOX_VLAN_START
        self._topology: Dict[str, List[str]] = defaultdict(list)  
        self._lock = threading.Lock()
        self._flow_counter = 0

    def _next_flow_id(self) -> str:
        self._flow_counter += 1
        return f"FLOW-{self._flow_counter:08d}"

    def install_flow(self, node_id: str, src_ip: str, dst_ip: str,
                     action: str, priority: int = 100,
                     bandwidth_limit: float = 100.0,
                     protocol: str = '*',
                     src_port: int = 0, dst_port: int = 0,
                     vlan_id: Optional[int] = None) -> FlowEntry:
        flow = FlowEntry(
            flow_id=self._next_flow_id(),
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            priority=priority,
            action=action,
            vlan_id=vlan_id,
            bandwidth_limit=bandwidth_limit
        )
        with self._lock:
            self._flow_tables[node_id] = [
                f for f in self._flow_tables[node_id]
                if not (f.src_ip == src_ip and f.dst_ip == dst_ip
                        and f.protocol == protocol and f.is_active)
            ]
            self._flow_tables[node_id].append(flow)
            self._flow_tables[node_id].sort(key=lambda f: f.priority, reverse=True)

        logger.debug(f"[FLOW] Installed {flow.flow_id} on {node_id}: "
                     f"{src_ip}→{dst_ip} action={action}")
        return flow

    def install_blackhole_flow(self, node_id: str, src_ip: str) -> FlowEntry:
        return self.install_flow(
            node_id=node_id,
            src_ip=src_ip,
            dst_ip='*',
            action='DROP',
            priority=65535,   
            bandwidth_limit=0
        )

    def install_redirect_flow(self, node_id: str, src_ip: str,
                               redirect_ip: str) -> FlowEntry:
        return self.install_flow(
            node_id=node_id,
            src_ip=src_ip,
            dst_ip='*',
            action=f'REDIRECT:{redirect_ip}',
            priority=64000
        )

    def isolate_node(self, node_id: str) -> int:
        with self._lock:
            vlan_id = self._next_sandbox_vlan
            self._next_sandbox_vlan += 1
            if self._next_sandbox_vlan > 4094:
                self._next_sandbox_vlan = self.SANDBOX_VLAN_START
            self._sandbox_vlans.add(vlan_id)
            self._vlan_assignments[node_id] = vlan_id

        self.install_flow(
            node_id=node_id,
            src_ip='*',
            dst_ip='*',
            action=f'VLAN_ISOLATE:{vlan_id}',
            priority=60000,
            vlan_id=vlan_id
        )
        logger.warning(f"[FLOW] Node {node_id} ISOLATED → VLAN {vlan_id}")
        return vlan_id

    def compute_load_balanced_paths(self, src: str, dst: str,
                                     num_paths: int = 3) -> List[List[str]]:
        """
        Tính toán nhiều đường dẫn song song (ECMP - Equal Cost Multi-Path).
        Sử dụng modified Yen's K-Shortest Paths.
        """
        if src not in self._topology or dst not in self._topology:
            return [[src, dst]]  # Fallback: direct

        paths = []
    
        queue_bfs = deque([[src]])
        visited_global = set()

        while queue_bfs and len(paths) < num_paths:
            path = queue_bfs.popleft()
            current = path[-1]

            if current == dst:
                paths.append(path)
                continue

            if current in visited_global:
                continue
            visited_global.add(current)

            for neighbor in self._topology.get(current, []):
                if neighbor not in path:  # No cycles
                    queue_bfs.append(path + [neighbor])

        if not paths:
            paths = [[src, dst]]

        logger.debug(f"[FLOW] Computed {len(paths)} paths from {src} to {dst}")
        return paths

    def cleanup_expired_flows(self):
        """Dọn dẹp các flow đã hết hạn"""
        cleaned = 0
        with self._lock:
            for node_id in self._flow_tables:
                before = len(self._flow_tables[node_id])
                self._flow_tables[node_id] = [
                    f for f in self._flow_tables[node_id]
                    if not f.is_expired()
                ]
                cleaned += before - len(self._flow_tables[node_id])
        if cleaned > 0:
            logger.debug(f"[FLOW] Cleaned up {cleaned} expired flows")

    def get_flow_stats(self) -> Dict:
        total_flows = sum(len(flows) for flows in self._flow_tables.values())
        return {
            "total_flows":    total_flows,
            "nodes_managed":  len(self._flow_tables),
            "sandbox_vlans":  len(self._sandbox_vlans),
            "active_sandboxes": list(self._sandbox_vlans)
        }

class MAPEKController:
    MONITOR_INTERVAL    = 2.0    
    ANALYZE_INTERVAL    = 5.0
    PLAN_INTERVAL       = 10.0
    EXECUTE_INTERVAL    = 1.0   
    def __init__(self):
        self.encryption      = EncryptionEngine()
        self.port_knock      = PortKnockingEngine(os.urandom(32))
        self.protocol_mux    = ProtocolMultiplexer(self.encryption)
        self.risk_engine     = RiskScoringEngine()
        self.ddos_defense    = DDoSDefenseEngine()
        self.flow_manager    = FlowTableManager()
        self._nodes: Dict[str, NetworkNode] = {}
        self._traffic_samples: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        self._pending_actions: queue.PriorityQueue = queue.PriorityQueue()
        self._action_counter: int = 0  
        self._executed_actions: List[Dict] = []
        self._security_events: List[SecurityEvent] = []
        self._policies: List[Dict] = []
        self._running = False
        self._threads: List[threading.Thread] = []
        self._lock = threading.Lock()

        logger.info(f"[MAPE-K] Controller initialized: {CONTROLLER_ID}")

    def register_node(self, node: NetworkNode):
        with self._lock:
            self._nodes[node.node_id] = node

        node.token_bucket = TokenBucket(
            rate=node.authorized_bw * 125000, 
            capacity=node.authorized_bw * 125000 * 2
        )

        self.flow_manager.install_flow(
            node_id=node.node_id,
            src_ip='*', dst_ip='*',
            action='FORWARD',
            priority=1,
            bandwidth_limit=node.authorized_bw
        )

        logger.info(f"[MAPE-K] Node registered: {node.node_id} ({node.ip_address}) "
                    f"type={node.node_type} bw={node.authorized_bw}Mbps")

    def submit_traffic_sample(self, sample: TrafficSample):
        self._traffic_samples[sample.node_id].append(sample)

    def _monitor_phase(self):
        logger.debug("[MONITOR] Starting monitoring cycle")

        with self._lock:
            nodes = list(self._nodes.values())

        for node in nodes:
            heartbeat_age = time.time() - node.last_heartbeat
            if heartbeat_age > 30.0 and node.state != NodeState.OFFLINE:
                logger.warning(f"[MONITOR] Node {node.node_id} heartbeat lost "
                                f"({heartbeat_age:.0f}s ago)")
                node.state = NodeState.OFFLINE

            samples = self._traffic_samples[node.node_id]
            if not samples:
                continue

            latest = samples[-1]

            if node.token_bucket:
                utilization = node.token_bucket.get_utilization()
                if utilization > 0.9:
                    logger.warning(f"[MONITOR] {node.node_id} token bucket "
                                   f"{utilization*100:.1f}% full")

            logger.debug(f"[MONITOR] {node.node_id}: "
                         f"pps={latest.packets_per_sec:.0f}, "
                         f"bw={(latest.bytes_per_sec*8/1e6):.2f}Mbps, "
                         f"per={latest.packet_error_rate:.4f}")

    def _analyze_phase(self):
        logger.debug("[ANALYZE] Starting analysis cycle")

        with self._lock:
            nodes = list(self._nodes.values())

        for node in nodes:
            samples = list(self._traffic_samples[node.node_id])
            if not samples:
                continue

            if len(samples) >= 20 and node.node_id not in self.risk_engine._baselines:
                self.risk_engine.establish_baseline(node.node_id, samples[:20])

            latest = samples[-1]

            risk_score, risk_level, findings = self.risk_engine.assess(node, latest)
            node.update_risk(risk_score)

            if findings:
                for finding in findings:
                    logger.warning(f"[ANALYZE] {node.node_id}: {finding}")

            attack = self.ddos_defense.analyze_traffic_pattern(node.ip_address, latest)
            if attack:
                event = SecurityEvent(
                    severity="ALERT",
                    event_type=attack.value,
                    source_node=node.node_id,
                    details={
                        "risk_score": risk_score,
                        "findings": findings,
                        "pps": latest.packets_per_sec
                    }
                )
                self._security_events.append(event)
                logger.warning(f"[ANALYZE] ATTACK DETECTED on {node.node_id}: {attack.value}")

            if risk_level.low >= self.risk_engine.SUSPICIOUS_THRESHOLD:
                priority = -risk_score  
                self._action_counter += 1
                self._pending_actions.put((priority, self._action_counter, {
                    "node_id":    node.node_id,
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                    "attack":     attack,
                    "findings":   findings,
                    "sample":     latest
                }))

    def _plan_phase(self):
        logger.debug("[PLAN] Starting planning cycle")

        actions_to_plan = []
        try:
            while True:
                priority, seq, action_data = self._pending_actions.get_nowait()
                actions_to_plan.append((-priority, action_data)) 
        except queue.Empty:
            pass

        if not actions_to_plan:
            return

        for risk_score, data in sorted(actions_to_plan, key=lambda x: x[0], reverse=True):
            node_id = data["node_id"]
            risk_level = data["risk_level"]
            attack = data.get("attack")

            with self._lock:
                node = self._nodes.get(node_id)
            if not node:
                continue

            planned_action = self._determine_action(node, risk_score, risk_level, attack)
            if planned_action:           
                self._action_counter += 1
                self._pending_actions.put((-999, self._action_counter, {
                    "type":     "EXECUTE",
                    "node_id":  node_id,
                    "action":   planned_action,
                    "priority": risk_score
                }))
                logger.info(f"[PLAN] Planned action for {node_id}: {planned_action['type']}")

    def _determine_action(self, node: NetworkNode, risk_score: float,
                           risk_level: RiskLevel,
                           attack: Optional[AttackPattern]) -> Optional[Dict]:

        if node.state in (NodeState.BLACKHOLED, NodeState.OFFLINE):
            return None

        if risk_level in (RiskLevel.CRITICAL, RiskLevel.CATASTROPHIC):
            if node.state != NodeState.BLACKHOLED:
                return {
                    "type":     "BLACKHOLE",
                    "reason":   f"Risk score {risk_score:.2f} exceeds catastrophic threshold",
                    "attack":   attack.value if attack else "unknown"
                }

        elif risk_level == RiskLevel.HIGH:
            if node.state not in (NodeState.ISOLATED, NodeState.BLACKHOLED):
                return {
                    "type":     "ISOLATE",
                    "reason":   f"Risk score {risk_score:.2f} exceeds high threshold",
                    "attack":   attack.value if attack else "anomaly"
                }

        elif risk_level == RiskLevel.MEDIUM:
            if node.encryption_algo == EncryptionAlgorithm.AES_256_GCM:
                return {
                    "type":     "ENCRYPT_SWITCH",
                    "new_algo": EncryptionAlgorithm.CHACHA20_POLY,
                    "reason":   "Medium risk: switching to ChaCha20"
                }

        elif risk_level == RiskLevel.LOW:
            return {
                "type":    "RATE_LIMIT",
                "new_bw":  node.authorized_bw * 0.5,
                "reason":  "Low risk: bandwidth throttle 50%"
            }

        if attack and node.state not in (NodeState.BLACKHOLED,):
            if attack in (AttackPattern.DDOS_VOLUMETRIC, AttackPattern.DDOS_PROTOCOL):
                return {
                    "type":   "DDOS_MITIGATION",
                    "attack": attack.value,
                    "reason": "Active DDoS detected"
                }

        return None

    def _execute_phase(self):
        execute_actions = []
        try:
            while True:
                priority, seq, data = self._pending_actions.get_nowait()
                if data.get("type") == "EXECUTE":
                    execute_actions.append(data)
                else:
                    self._action_counter += 1
                    self._pending_actions.put((priority, self._action_counter, data))
                    break
        except queue.Empty:
            pass

        for action_data in execute_actions:
            self._dispatch_action(action_data)

    def _dispatch_action(self, action_data: Dict):
        node_id = action_data.get("node_id")
        action = action_data.get("action", {})
        action_type = action.get("type", "")

        with self._lock:
            node = self._nodes.get(node_id)
        if not node:
            return

        logger.info(f"[EXECUTE] Dispatching {action_type} to {node_id} "
                    f"via {node.current_protocol.value}")

        if action_type == "BLACKHOLE":
            self._execute_blackhole(node, action)
        elif action_type == "ISOLATE":
            self._execute_isolation(node, action)
        elif action_type == "ENCRYPT_SWITCH":
            self._execute_encryption_switch(node, action)
        elif action_type == "RATE_LIMIT":
            self._execute_rate_limit(node, action)
        elif action_type == "DDOS_MITIGATION":
            self._execute_ddos_mitigation(node, action)
        elif action_type == "PROTOCOL_FAILOVER":
            self._execute_protocol_failover(node, action)

        self._executed_actions.append({
            "timestamp": time.time(),
            "node_id":   node_id,
            "action":    action_type,
            "details":   action,
            "protocol":  node.current_protocol.value
        })

    def _execute_blackhole(self, node: NetworkNode, action: Dict):
        """Thực thi Blackhole Routing"""
        node.state = NodeState.BLACKHOLED
        self.ddos_defense.blackhole_ip(node.ip_address, action.get("reason", ""))
        self.flow_manager.install_blackhole_flow("*", node.ip_address)

        with self._lock:
            all_nodes = list(self._nodes.values())
        for other_node in all_nodes:
            if other_node.node_id != node.node_id:
                self.flow_manager.install_blackhole_flow(
                    other_node.node_id, node.ip_address
                )

        event = SecurityEvent(
            severity="CRITICAL",
            event_type="BLACKHOLE_EXECUTED",
            source_node=node.node_id,
            details=action,
            action_taken="Blackhole route installed on all nodes"
        )
        self._security_events.append(event)
        logger.critical(f"[EXECUTE] ☠ BLACKHOLE executed: {node.node_id} ({node.ip_address})")

    def _execute_isolation(self, node: NetworkNode, action: Dict):
        vlan_id = self.flow_manager.isolate_node(node.node_id)
        node.state = NodeState.ISOLATED
        node.sandbox_vlan = vlan_id

        new_key = self.encryption.rotate_key(
            node.node_id,
            EncryptionAlgorithm.CHACHA20_POLY,
            reason="isolation_triggered"
        )

        event = SecurityEvent(
            severity="ALERT",
            event_type="NODE_ISOLATED",
            source_node=node.node_id,
            details={**action, "sandbox_vlan": vlan_id},
            action_taken=f"Isolated to VLAN {vlan_id}, encryption rotated"
        )
        self._security_events.append(event)
        logger.warning(f"[EXECUTE]  ISOLATED: {node.node_id} → VLAN {vlan_id}")

    def _execute_encryption_switch(self, node: NetworkNode, action: Dict):
        new_algo = action.get("new_algo", EncryptionAlgorithm.CHACHA20_POLY)
        self.encryption.rotate_key(node.node_id, new_algo, reason=action.get("reason", ""))
        old_algo = node.encryption_algo
        node.encryption_algo = new_algo
        node.anomaly_count += 1
        logger.warning(f"[EXECUTE]  Encryption switch: {node.node_id} "
                       f"{old_algo.value} → {new_algo.value}")

    def _execute_rate_limit(self, node: NetworkNode, action: Dict):
        new_bw = action.get("new_bw", node.authorized_bw * 0.5)
        if node.token_bucket:
            node.token_bucket.adjust_rate(new_bw * 125000)
        node.state = NodeState.DEGRADED
        logger.info(f"[EXECUTE] Rate limit: {node.node_id} "
                    f"{node.authorized_bw:.0f}→{new_bw:.0f} Mbps")

    def _execute_ddos_mitigation(self, node: NetworkNode, action: Dict):
        attack = action.get("attack", "")
        if node.token_bucket:
            node.token_bucket.adjust_rate(node.authorized_bw * 125000 * 0.1)  # 10%

        self.flow_manager.install_flow(
            node_id=node.node_id,
            src_ip='*', dst_ip='*',
            action='RATE_LIMIT_STRICT',
            priority=55000
        )

        if self.protocol_mux.should_failover(node.current_protocol):
            self.protocol_mux.perform_failover(
                node.current_protocol,
                f"DDoS mitigation: {attack}"
            )

        node.state = NodeState.SUSPICIOUS
        logger.warning(f"[EXECUTE] 🛡 DDoS mitigation activated: {node.node_id} ({attack})")

    def _execute_protocol_failover(self, node: NetworkNode, action: Dict):
        reason = action.get("reason", "failover")
        new_proto = self.protocol_mux.perform_failover(node.current_protocol, reason)
        if new_proto:
            old_proto = node.current_protocol
            node.current_protocol = new_proto
            logger.warning(f"[EXECUTE]  Protocol failover: {node.node_id} "
                           f"{old_proto.value} → {new_proto.value}")

    def start(self):
        self._running = True

        def monitor_loop():
            while self._running:
                try:
                    self._monitor_phase()
                except Exception as e:
                    logger.error(f"[MONITOR] Error: {e}", exc_info=True)
                time.sleep(self.MONITOR_INTERVAL)

        def analyze_loop():
            while self._running:
                try:
                    self._analyze_phase()
                except Exception as e:
                    logger.error(f"[ANALYZE] Error: {e}", exc_info=True)
                time.sleep(self.ANALYZE_INTERVAL)

        def plan_loop():
            while self._running:
                try:
                    self._plan_phase()
                except Exception as e:
                    logger.error(f"[PLAN] Error: {e}", exc_info=True)
                time.sleep(self.PLAN_INTERVAL)

        def execute_loop():
            while self._running:
                try:
                    self._execute_phase()
                except Exception as e:
                    logger.error(f"[EXECUTE] Error: {e}", exc_info=True)
                time.sleep(self.EXECUTE_INTERVAL)

        def flow_cleanup_loop():
            while self._running:
                self.flow_manager.cleanup_expired_flows()
                time.sleep(60)

        def port_knock_rotation_loop():
            while self._running:
                time.sleep(3600) 
                self.port_knock.rotate_sequence()

        thread_configs = [
            ("Monitor",   monitor_loop),
            ("Analyze",   analyze_loop),
            ("Plan",      plan_loop),
            ("Execute",   execute_loop),
            ("FlowClean", flow_cleanup_loop),
            ("PortKnock", port_knock_rotation_loop),
        ]

        for name, target in thread_configs:
            t = threading.Thread(target=target, name=f"SDN-{name}", daemon=True)
            t.start()
            self._threads.append(t)
            logger.info(f"[MAPE-K] Thread started: SDN-{name}")

        logger.info(f"""
╔══════════════════════════════════════════════════════╗
║  SDN Controller ACTIVE: {CONTROLLER_ID}  ║
║  MAPE-K Loop: RUNNING                                ║
║  Threads: {len(self._threads)} active                              ║
╚══════════════════════════════════════════════════════╝
        """)

    def stop(self):
        self._running = False
        logger.info("[MAPE-K] Shutdown initiated")

    def get_system_status(self) -> Dict:
        with self._lock:
            nodes = list(self._nodes.values())

        node_states = defaultdict(int)
        for node in nodes:
            node_states[node.state.name] += 1

        return {
            "controller_id":   CONTROLLER_ID,
            "version":         VERSION,
            "timestamp":       time.time(),
            "uptime":          "active",
            "nodes": {
                "total":       len(nodes),
                "by_state":    dict(node_states)
            },
            "flows":           self.flow_manager.get_flow_stats(),
            "crypto":          self.encryption.get_rotation_stats(),
            "defense":         self.ddos_defense.get_defense_summary(),
            "protocol":        {
                "active":      self.protocol_mux.get_active_protocol().value,
                "health":      self.protocol_mux.get_protocol_health_report()
            },
            "security_events": len(self._security_events),
            "executed_actions": len(self._executed_actions)
        }
