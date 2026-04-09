
import random
import time
import math
import threading
from collections import defaultdict
from typing import List, Dict
from sdn_core import (
    MAPEKController, NetworkNode, TrafficSample,
    NodeState, ProtocolType, EncryptionAlgorithm,
    AttackPattern, RiskLevel, logger
)
class NetworkAgentSimulator:
    def __init__(self, node: NetworkNode, controller: MAPEKController):
        self.node = node
        self.controller = controller
        self._scenario = "normal"
        self._attack_intensity = 0.0
        self._running = False
        self._thread = None
        self._packet_seq = 0
        self._baseline_pps = random.uniform(1000, 5000)
        self._baseline_bw = random.uniform(10, 50)  # Mbps
        self._baseline_per = random.uniform(0.001, 0.005)

    def set_scenario(self, scenario: str, intensity: float = 1.0):
        self._scenario = scenario
        self._attack_intensity = intensity
        logger.info(f"[AGENT-{self.node.node_id}] Scenario set: {scenario} "
                    f"(intensity={intensity:.1f})")

    def _generate_sample(self) -> TrafficSample:
        """Tạo mẫu traffic theo kịch bản hiện tại"""
        t = time.time()

        if self._scenario == "normal":
            pps = self._baseline_pps * random.gauss(1.0, 0.1)
            bps = self._baseline_bw * 1e6 / 8 * random.gauss(1.0, 0.1)
            per = self._baseline_per * random.uniform(0.5, 1.5)
            syn = int(pps * 0.1)
            icmp = int(pps * 0.02)
            dns_rate = random.uniform(10, 100)
            src_ips = {f"192.168.{random.randint(1,254)}.{random.randint(1,254)}":
                       random.randint(1, 20) for _ in range(random.randint(5, 30))}

        elif self._scenario == "ddos_volumetric":
            age = t - getattr(self, '_attack_start', t)
            setattr(self, '_attack_start', getattr(self, '_attack_start', t))
            multiplier = math.exp(min(age * 0.1, 3)) * self._attack_intensity
            pps = self._baseline_pps * multiplier * 20
            bps = self._baseline_bw * 1e6 / 8 * multiplier * 15
            per = 0.02
            syn = int(pps * 0.3)
            icmp = int(pps * 0.4)
            dns_rate = random.uniform(100, 500)
            # Nhiều nguồn IP (botnet simulation)
            src_ips = {f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}":
                       random.randint(1, 100) for _ in range(random.randint(200, 800))}

        elif self._scenario == "ddos_syn":
            # SYN Flood
            pps = self._baseline_pps * 50 * self._attack_intensity
            bps = self._baseline_bw * 1e6 / 8 * 10
            per = 0.001  # SYN packets ít lỗi
            syn = int(pps * 0.95)  # 95% là SYN
            icmp = 0
            dns_rate = 0
            src_ips = {f"172.{random.randint(16,31)}.{random.randint(0,255)}.{random.randint(1,254)}":
                       1 for _ in range(random.randint(1000, 5000))}  # Spoofed IPs

        elif self._scenario == "ddos_dns_amp":
            # DNS Amplification
            pps = self._baseline_pps * 5
            bps = self._baseline_bw * 1e6 / 8 * 100  # UDP amplification: nhỏ vào, lớn ra
            per = 0.005
            syn = 0
            icmp = 0
            dns_rate = 5000 * self._attack_intensity  # Cực nhiều DNS queries
            src_ips = {f"8.8.{random.randint(0,255)}.{random.randint(1,254)}": 1
                       for _ in range(50)}

        elif self._scenario == "port_scan":
            # Port Scanning - ít packet, nhiều IP khác nhau
            pps = 50 * self._attack_intensity
            bps = 1000
            per = 0.4   # Nhiều reset packets
            syn = int(pps * 0.9)
            icmp = 0
            dns_rate = 0
            src_ips = {"192.168.1.100": int(pps)}  # Một nguồn duy nhất

        elif self._scenario == "hijacking":
            # Giả mạo signature
            pps = self._baseline_pps
            bps = self._baseline_bw * 1e6 / 8
            per = 0.15   # Nhiều lỗi do lệnh bị replay/tamper
            syn = int(pps * 0.2)
            icmp = int(pps * 0.1)
            dns_rate = 20
            src_ips = {self.node.ip_address: int(pps * 0.8),
                       "192.168.1.1": int(pps * 0.2)}

        elif self._scenario == "degraded":
            # Hiệu năng giảm (không phải tấn công)
            pps = self._baseline_pps * 0.3
            bps = self._baseline_bw * 1e6 / 8 * 0.3
            per = 0.08
            syn = int(pps * 0.15)
            icmp = int(pps * 0.05)
            dns_rate = 5
            src_ips = {f"10.0.0.{i}": 1 for i in range(5)}

        else:
            # Fallback to normal
            pps = self._baseline_pps
            bps = self._baseline_bw * 1e6 / 8
            per = self._baseline_per
            syn = int(pps * 0.1)
            icmp = int(pps * 0.02)
            dns_rate = 50
            src_ips = {}

        return TrafficSample(
            node_id=self.node.node_id,
            timestamp=t,
            packets_per_sec=max(0, pps + random.gauss(0, pps * 0.05)),
            bytes_per_sec=max(0, bps + random.gauss(0, bps * 0.05)),
            packet_error_rate=min(1.0, max(0, per + random.gauss(0, per * 0.1))),
            authorized_level=self.node.authorized_bw,
            src_ip_histogram=src_ips,
            protocol_dist={
                'tcp': random.uniform(0.5, 0.9),
                'udp': random.uniform(0.05, 0.4),
                'icmp': random.uniform(0.01, 0.1)
            },
            latency_ms=random.uniform(1, 50) if self._scenario == "normal" else random.uniform(50, 500),
            jitter_ms=random.uniform(0.1, 5),
            connection_count=int(max(1, pps / 10)),
            syn_count=int(max(0, syn)),
            icmp_count=int(max(0, icmp)),
            dns_query_rate=max(0, dns_rate)
        )

    def start(self, interval: float = 2.0):
        """Bắt đầu gửi samples theo chu kỳ"""
        self._running = True

        def loop():
            while self._running:
                try:
                    sample = self._generate_sample()
                    self.controller.submit_traffic_sample(sample)
                    self.node.last_heartbeat = time.time()
                except Exception as e:
                    logger.error(f"[AGENT-{self.node.node_id}] Error: {e}")
                time.sleep(interval)

        self._thread = threading.Thread(
            target=loop,
            name=f"Agent-{self.node.node_id}",
            daemon=True
        )
        self._thread.start()

    def stop(self):
        self._running = False


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 11: SCENARIO ORCHESTRATOR
# ═══════════════════════════════════════════════════════════════════════════════

class ScenarioOrchestrator:
    """
    Điều phối các kịch bản tấn công theo thời gian.
    Cho phép test toàn bộ các cơ chế phòng thủ.
    """

    def __init__(self, controller: MAPEKController,
                 agents: Dict[str, NetworkAgentSimulator]):
        self.controller = controller
        self.agents = agents

    def run_scenario_ddos_escalation(self, target_node_id: str):
        """
        Kịch bản DDoS leo thang:
        t=0s: Normal
        t=10s: Low DDoS
        t=20s: Medium DDoS (exponential growth)
        t=30s: Catastrophic DDoS → Blackhole triggered
        """
        logger.warning(f"[SCENARIO] Starting DDoS Escalation on {target_node_id}")
        agent = self.agents.get(target_node_id)
        if not agent:
            return

        def escalate():
            time.sleep(5)
            logger.info("[SCENARIO] Phase 1: Normal traffic")
            agent.set_scenario("normal")

            time.sleep(10)
            logger.info("[SCENARIO] Phase 2: Low DDoS starts")
            agent.set_scenario("ddos_volumetric", intensity=0.5)

            time.sleep(10)
            logger.info("[SCENARIO] Phase 3: DDoS intensifying")
            agent.set_scenario("ddos_volumetric", intensity=1.5)

            time.sleep(10)
            logger.info("[SCENARIO] Phase 4: CRITICAL DDoS - expecting BLACKHOLE")
            agent.set_scenario("ddos_volumetric", intensity=5.0)

            time.sleep(20)
            logger.info("[SCENARIO] Phase 5: Attack subsiding, monitoring recovery")
            agent.set_scenario("degraded")

        t = threading.Thread(target=escalate, daemon=True, name="Scenario-DDoS")
        t.start()

    def run_scenario_syn_flood(self, target_node_id: str):
        """Kịch bản SYN Flood"""
        logger.warning(f"[SCENARIO] Starting SYN Flood on {target_node_id}")
        agent = self.agents.get(target_node_id)
        if not agent:
            return

        def attack():
            time.sleep(3)
            agent.set_scenario("ddos_syn", intensity=1.0)
            time.sleep(15)
            agent.set_scenario("ddos_syn", intensity=3.0)
            time.sleep(10)
            agent.set_scenario("normal")

        t = threading.Thread(target=attack, daemon=True, name="Scenario-SYN")
        t.start()

    def run_scenario_dns_amplification(self, target_node_id: str):
        """Kịch bản DNS Amplification"""
        logger.warning(f"[SCENARIO] Starting DNS Amplification on {target_node_id}")
        agent = self.agents.get(target_node_id)
        if not agent:
            return

        def attack():
            time.sleep(2)
            agent.set_scenario("ddos_dns_amp", intensity=2.0)
            time.sleep(20)
            agent.set_scenario("normal")

        t = threading.Thread(target=attack, daemon=True, name="Scenario-DNS")
        t.start()

    def run_scenario_hijacking(self, target_node_id: str):
        """
        Kịch bản Hijacking:
        Hệ thống con gửi lệnh không hợp lệ (chữ ký số không khớp)
        → Controller phát hiện, switch encryption + sandbox
        """
        logger.warning(f"[SCENARIO] Starting Hijacking Attack on {target_node_id}")
        agent = self.agents.get(target_node_id)
        if not agent:
            return

        def attack():
            time.sleep(2)
            # Mô phỏng signature mismatch
            with agent.node.__class__.__mro__[0]:
                pass
            agent.set_scenario("hijacking", intensity=1.0)
            time.sleep(15)
            agent.set_scenario("normal")

        t = threading.Thread(target=attack, daemon=True, name="Scenario-Hijack")
        t.start()

    def run_scenario_port_knocking_demo(self, src_ip: str):
        """Demo Port Knocking"""
        logger.info(f"[SCENARIO] Port Knocking demo from {src_ip}")
        pk = self.controller.port_knock
        sequence = pk._default_sequence

        # Gõ sai trước
        logger.info("[PORTKNOCK-DEMO] Sending WRONG sequence...")
        for port in [1111, 2222, 3333]:
            result = pk.register_knock(src_ip, port)
            logger.info(f"  Knock port {port} → {result}")
            time.sleep(0.5)

        time.sleep(1)
        # Gõ đúng
        logger.info(f"[PORTKNOCK-DEMO] Sending CORRECT sequence: {sequence}")
        for port in sequence:
            result = pk.register_knock(src_ip, port)
            logger.info(f"  Knock port {port} → {result}")
            time.sleep(0.3)

        if pk.is_access_granted(src_ip):
            logger.info(f"[PORTKNOCK-DEMO] ✓ Management port OPENED for {src_ip}")
        else:
            logger.warning(f"[PORTKNOCK-DEMO] ✗ Access denied for {src_ip}")

    def run_all_scenarios(self, agents: Dict[str, NetworkAgentSimulator]):
        """Chạy tất cả kịch bản đồng thời trên các nodes khác nhau"""
        node_ids = list(agents.keys())
        if len(node_ids) < 4:
            logger.warning("[SCENARIO] Need at least 4 nodes for full demo")
            return

        self.run_scenario_ddos_escalation(node_ids[0])
        time.sleep(2)
        self.run_scenario_syn_flood(node_ids[1])
        time.sleep(2)
        self.run_scenario_dns_amplification(node_ids[2])
        time.sleep(2)
        self.run_scenario_hijacking(node_ids[3])

        # Port knocking demo
        threading.Thread(
            target=lambda: self.run_scenario_port_knocking_demo("192.168.99.1"),
            daemon=True
        ).start()


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 12: NETWORK TOPOLOGY BUILDER
# ═══════════════════════════════════════════════════════════════════════════════

def build_sample_topology(controller: MAPEKController) -> Dict[str, NetworkAgentSimulator]:
    nodes_config = [
        # (node_id, ip, mac, hostname, type, authorized_bw)
        ("FW-001",    "10.0.0.1",   "AA:BB:CC:00:00:01", "edge-firewall",   "firewall", 1000.0),
        ("CR-001",    "10.0.1.1",   "AA:BB:CC:00:01:01", "core-router-1",   "router",   500.0),
        ("CR-002",    "10.0.1.2",   "AA:BB:CC:00:01:02", "core-router-2",   "router",   500.0),
        ("DS-001",    "10.1.0.1",   "AA:BB:CC:00:02:01", "dist-switch-1",   "switch",   200.0),
        ("DS-002",    "10.1.0.2",   "AA:BB:CC:00:02:02", "dist-switch-2",   "switch",   200.0),
        ("DS-003",    "10.1.0.3",   "AA:BB:CC:00:02:03", "dist-switch-3",   "switch",   200.0),
        ("DS-004",    "10.1.0.4",   "AA:BB:CC:00:02:04", "dist-switch-4",   "switch",   200.0),
        ("HOST-001",  "10.2.0.1",   "BB:CC:DD:00:03:01", "workstation-01",  "host",     100.0),
        ("HOST-002",  "10.2.0.2",   "BB:CC:DD:00:03:02", "workstation-02",  "host",     100.0),
        ("HOST-003",  "10.2.0.3",   "BB:CC:DD:00:03:03", "workstation-03",  "host",     100.0),
        ("HOST-004",  "10.2.0.4",   "BB:CC:DD:00:03:04", "workstation-04",  "host",     100.0),
        ("SRV-001",   "10.3.0.1",   "CC:DD:EE:00:04:01", "app-server-01",   "host",     500.0),
        ("IDS-001",   "10.4.0.1",   "DD:EE:FF:00:05:01", "ids-sensor-01",   "ids",      50.0),
    ]

    agents = {}
    for (node_id, ip, mac, hostname, ntype, bw) in nodes_config:
        node = NetworkNode(
            node_id=node_id,
            ip_address=ip,
            mac_address=mac,
            hostname=hostname,
            node_type=ntype,
            authorized_bw=bw,
            encryption_algo=EncryptionAlgorithm.AES_256_GCM,
            current_protocol=ProtocolType.GRPC_TLS13
        )
        controller.register_node(node)

        agent = NetworkAgentSimulator(node, controller)
        agent.set_scenario("normal")
        agent.start(interval=2.0)
        agents[node_id] = agent

    # Xây dựng topology (adjacency)
    topology_edges = [
        ("FW-001",   "CR-001"),
        ("FW-001",   "CR-002"),
        ("CR-001",   "DS-001"),
        ("CR-001",   "DS-002"),
        ("CR-002",   "DS-003"),
        ("CR-002",   "DS-004"),
        ("DS-001",   "HOST-001"),
        ("DS-001",   "HOST-002"),
        ("DS-002",   "HOST-003"),
        ("DS-002",   "HOST-004"),
        ("DS-003",   "SRV-001"),
        ("DS-004",   "IDS-001"),
        ("CR-001",   "CR-002"),   # Redundant core link
    ]

    for src, dst in topology_edges:
        controller.flow_manager._topology[src].append(dst)
        controller.flow_manager._topology[dst].append(src)

    logger.info(f"[TOPOLOGY] Built network with {len(nodes_config)} nodes, "
                f"{len(topology_edges)} links")
    return agents


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 13: REPORTING & DASHBOARD
# ═══════════════════════════════════════════════════════════════════════════════

class SystemDashboard:
    """Dashboard báo cáo trạng thái hệ thống theo thời gian thực"""

    def __init__(self, controller: MAPEKController):
        self.controller = controller
        self._running = False

    def start(self, interval: float = 15.0):
        self._running = True

        def loop():
            while self._running:
                try:
                    self._print_dashboard()
                except Exception as e:
                    logger.error(f"[DASHBOARD] Error: {e}")
                time.sleep(interval)

        t = threading.Thread(target=loop, name="Dashboard", daemon=True)
        t.start()

    def stop(self):
        self._running = False

    def _print_dashboard(self):
        status = self.controller.get_system_status()

        print("\n" + "═" * 80)
        print(f"  SDN CONTROLLER DASHBOARD  |  {status['controller_id']}")
        print("═" * 80)

        # Node states
        print("\n  NODE STATUS:")
        node_states = status['nodes']['by_state']
        for state, count in node_states.items():
            icon = {
                'ONLINE': '✓', 'DEGRADED': '⚠', 'SUSPICIOUS': '?',
                'ISOLATED': '🔒', 'BLACKHOLED': '☠', 'OFFLINE': '✗'
            }.get(state, '-')
            bar = '█' * count
            print(f"    {icon} {state:<15} {bar} ({count})")

        # Flow stats
        flows = status['flows']
        print(f"\n  FLOW TABLE:")
        print(f"    Total flows:      {flows['total_flows']}")
        print(f"    Managed nodes:    {flows['nodes_managed']}")
        print(f"    Sandbox VLANs:    {flows['sandbox_vlans']}")

        # Active protocol
        print(f"\n  COMMUNICATION:")
        print(f"    Active protocol:  {status['protocol']['active'].upper()}")

        # Crypto
        crypto = status['crypto']
        print(f"\n  ENCRYPTION:")
        print(f"    Active sessions:  {crypto['total_nodes']}")
        print(f"    Total rotations:  {crypto['total_rotations']}")

        # Defense
        defense = status['defense']
        print(f"\n  CYBER DEFENSE:")
        print(f"    Blackholed IPs:   {defense['blackholed_ips']}")
        print(f"    Rate-limited:     {defense['rate_limited_ips']}")
        print(f"    Security events:  {status['security_events']}")
        print(f"    Actions taken:    {status['executed_actions']}")

        # Risk distribution
        print(f"\n  RECENT EVENTS:")
        recent = defense.get('recent_attacks', [])
        for evt in recent[-5:]:
            print(f"    ⚡ {evt}")

        print("═" * 80)


# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 14: MAIN ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║    ███████╗██████╗ ███╗   ██╗    ███████╗██╗   ██╗███████╗████████╗███████╗║
║    ██╔════╝██╔══██╗████╗  ██║    ██╔════╝╚██╗ ██╔╝██╔════╝╚══██╔══╝██╔════╝║
║    ███████╗██║  ██║██╔██╗ ██║    ███████╗ ╚████╔╝ ███████╗   ██║   █████╗  ║
║    ╚════██║██║  ██║██║╚██╗██║    ╚════██║  ╚██╔╝  ╚════██║   ██║   ██╔══╝  ║
║    ███████║██████╔╝██║ ╚████║    ███████║   ██║   ███████║   ██║   ███████╗║
║    ╚══════╝╚═════╝ ╚═╝  ╚═══╝    ╚══════╝   ╚═╝   ╚══════╝   ╚═╝   ╚══════╝║
║                                                                              ║
║    SOFTWARE-DEFINED NETWORKING CONTROLLER  |  v3.7.1  |  CLASSIFIED        ║
║    4-Layer Architecture | MAPE-K Feedback Loop | Multi-Protocol Failover   ║
╚══════════════════════════════════════════════════════════════════════════════╝
    """)

    # 1. Khởi tạo Controller
    logger.info("Initializing SDN Controller...")
    controller = MAPEKController()

    # 2. Xây dựng topology và agents
    logger.info("Building network topology...")
    agents = build_sample_topology(controller)

    # 3. Khởi động controller
    controller.start()
    time.sleep(3)  # Chờ các threads ổn định

    # 4. Khởi động dashboard
    dashboard = SystemDashboard(controller)
    dashboard.start(interval=20.0)

    # 5. Khởi động orchestrator và chạy các kịch bản
    orchestrator = ScenarioOrchestrator(controller, agents)
    time.sleep(15)  # Chờ baseline được thiết lập

    logger.info("Starting attack scenarios...")
    orchestrator.run_all_scenarios(agents)

    # 6. Chạy vô hạn, in báo cáo mỗi 30 giây
    try:
        while True:
            time.sleep(30)

            # In risk scores
            print("\n  📊 RISK SCORES:")
            with controller._lock:
                for node_id, node in sorted(
                    controller._nodes.items(),
                    key=lambda x: x[1].risk_score, reverse=True
                )[:5]:
                    bar = '▓' * int(min(node.risk_score * 10, 30))
                    trend = node.get_risk_trend()
                    trend_arrow = '↑' if trend > 0.01 else ('↓' if trend < -0.01 else '→')
                    level = RiskLevel.from_score(node.risk_score)
                    print(f"    {node_id:<12} [{bar:<30}] "
                          f"R={node.risk_score:.3f} {trend_arrow} "
                          f"[{level.name}] STATE={node.state.name}")

    except KeyboardInterrupt:
        logger.info("Shutdown signal received")
        controller.stop()
        dashboard.stop()
        for agent in agents.values():
            agent.stop()
        logger.info("SDN Controller gracefully shut down.")


if __name__ == "__main__":
    main()
