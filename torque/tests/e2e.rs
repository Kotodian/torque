//! End-to-end tests for Torque XDP port forwarder.
//!
//! These tests create veth pairs and network namespaces to verify that the
//! real XDP program performs DNAT correctly. They require root privileges
//! and are gated behind `#[ignore]`.
//!
//! Run with:
//! ```bash
//! sudo -E cargo test -p torque --test e2e -- --ignored --test-threads=1
//! ```

use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::Duration;

// ── Constants ──────────────────────────────────────────────────────────

const CLIENT_IP: &str = "10.0.0.1";
const TARGET_IP: &str = "10.0.0.2";
const GATEWAY_IP: &str = "10.0.0.254";
const SUBNET: &str = "/24";

const POSITIVE_TIMEOUT: f64 = 5.0;
const NEGATIVE_TIMEOUT: f64 = 2.0;

// ── Helpers ────────────────────────────────────────────────────────────

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Run a command, assert success, return stdout.
fn run(prog: &str, args: &[&str]) -> String {
    let output = Command::new(prog)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {} {:?}: {}", prog, args, e));
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("{} {:?} failed ({}): {}", prog, args, output.status, stderr);
    }
    String::from_utf8_lossy(&output.stdout).to_string()
}

// ── TestEnv (RAII network namespace + veth pair) ───────────────────────

struct TestEnv {
    ns: String,
    veth_xdp: String,
    veth_peer: String,
}

impl TestEnv {
    fn new(test_id: &str) -> Self {
        // Interface names must be ≤15 chars
        Self {
            ns: format!("tq_{}", test_id),
            veth_xdp: format!("tq_{}", test_id),
            veth_peer: format!("tqp_{}", test_id),
        }
    }

    fn setup(&self) {
        // Create network namespace
        run("ip", &["netns", "add", &self.ns]);

        // Create veth pair
        run(
            "ip",
            &[
                "link",
                "add",
                &self.veth_xdp,
                "type",
                "veth",
                "peer",
                "name",
                &self.veth_peer,
            ],
        );

        // Move peer into namespace
        run("ip", &["link", "set", &self.veth_peer, "netns", &self.ns]);

        // Configure default-namespace side (gateway)
        run(
            "ip",
            &[
                "addr",
                "add",
                &format!("{}{}", GATEWAY_IP, SUBNET),
                "dev",
                &self.veth_xdp,
            ],
        );
        run("ip", &["link", "set", &self.veth_xdp, "up"]);

        // Configure namespace side (client + target IPs)
        self.exec_in_ns(&[
            "ip",
            "addr",
            "add",
            &format!("{}{}", CLIENT_IP, SUBNET),
            "dev",
            &self.veth_peer,
        ]);
        self.exec_in_ns(&[
            "ip",
            "addr",
            "add",
            &format!("{}{}", TARGET_IP, SUBNET),
            "dev",
            &self.veth_peer,
        ]);
        self.exec_in_ns(&["ip", "link", "set", &self.veth_peer, "up"]);
        self.exec_in_ns(&["ip", "link", "set", "lo", "up"]);

        // Allow packets with a local source address to be received.
        // After XDP_TX, the packet returns with src=CLIENT_IP which is local
        // in the namespace — the kernel drops these unless accept_local=1.
        run(
            "ip",
            &[
                "netns",
                "exec",
                &self.ns,
                "sysctl",
                "-qw",
                &format!("net.ipv4.conf.{}.accept_local=1", &self.veth_peer),
            ],
        );
        // Disable reverse path filtering which can also drop these packets
        run(
            "ip",
            &[
                "netns",
                "exec",
                &self.ns,
                "sysctl",
                "-qw",
                &format!("net.ipv4.conf.{}.rp_filter=0", &self.veth_peer),
            ],
        );
    }

    fn warmup_arp(&self) {
        // Ping gateway to populate ARP cache; ignore failure
        let _ = Command::new("ip")
            .args([
                "netns", "exec", &self.ns, "ping", "-c", "1", "-W", "2", GATEWAY_IP,
            ])
            .output();
    }

    fn exec_in_ns(&self, args: &[&str]) -> String {
        let mut full_args = vec!["netns", "exec", self.ns.as_str()];
        full_args.extend_from_slice(args);
        run("ip", &full_args)
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        // Deleting the namespace also removes the veth pair
        let _ = Command::new("ip").args(["netns", "del", &self.ns]).output();
    }
}

// ── TorqueProc (RAII torque process) ───────────────────────────────────

struct TorqueProc {
    child: Child,
}

impl TorqueProc {
    fn start_skb(iface: &str, rules: &[&str]) -> Self {
        Self::start_skb_with_sock(iface, rules, None)
    }

    fn start_skb_with_sock(iface: &str, rules: &[&str], sock: Option<&str>) -> Self {
        let binary = env!("CARGO_BIN_EXE_torque");
        let mut cmd = Command::new(binary);
        cmd.args(["run", "--iface", iface, "--skb-mode"]);
        for rule in rules {
            cmd.args(["--rule", rule]);
        }
        if let Some(sock_path) = sock {
            cmd.args(["--sock", sock_path]);
        }
        cmd.env("RUST_LOG", "info");
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn torque: {}", e));

        // Wait for XDP to attach + mgmt socket to start
        thread::sleep(Duration::from_millis(1500));

        Self { child }
    }
}

impl Drop for TorqueProc {
    fn drop(&mut self) {
        let _ = unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        let _ = self.child.wait();
    }
}

// ── UDP helpers (python3 one-liners via ip netns exec) ─────────────────

fn start_udp_server(env: &TestEnv, bind_ip: &str, port: u16, timeout: f64) -> Child {
    let script = format!(
        "import socket,sys\n\
         s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n\
         s.settimeout({})\n\
         s.bind(('{}',{}))\n\
         try:\n\
         \tdata,_=s.recvfrom(4096)\n\
         \tsys.stdout.write(data.decode())\n\
         \tsys.exit(0)\n\
         except socket.timeout:\n\
         \tsys.exit(1)",
        timeout, bind_ip, port
    );
    Command::new("ip")
        .args(["netns", "exec", &env.ns, "python3", "-c", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to start UDP server")
}

fn send_udp(env: &TestEnv, src_ip: &str, dst_ip: &str, dst_port: u16, payload: &str) {
    let script = format!(
        "import socket\n\
         s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n\
         s.bind(('{}',0))\n\
         s.sendto(b'{}',('{}',{}))\n\
         s.close()",
        src_ip, payload, dst_ip, dst_port
    );
    let output = Command::new("ip")
        .args(["netns", "exec", &env.ns, "python3", "-c", &script])
        .output()
        .expect("failed to send UDP");
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("send_udp failed: {}", stderr);
    }
}

fn wait_server(child: Child) -> (ExitStatus, String) {
    let output = child.wait_with_output().expect("failed to wait on server");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if !stderr.is_empty() {
        eprintln!("server stderr: {}", stderr);
    }
    (output.status, stdout)
}

// ── TestEnvRedirect (two namespaces, two veth pairs) ────────────────────

struct TestEnvRedirect {
    ns_client: String,
    ns_server: String,
    veth_ch: String, // host side, facing client
    veth_c: String,  // client namespace side
    veth_sh: String, // host side, facing server
    veth_s: String,  // server namespace side
}

impl TestEnvRedirect {
    fn new(test_id: &str) -> Self {
        Self {
            ns_client: format!("tc_{}", test_id),
            ns_server: format!("ts_{}", test_id),
            veth_ch: format!("tch_{}", test_id),
            veth_c: format!("tc_{}", test_id),
            veth_sh: format!("tsh_{}", test_id),
            veth_s: format!("ts_{}", test_id),
        }
    }

    fn setup(&self) {
        let client_ip = "10.0.0.1";
        let server_ip = "10.0.1.1";
        let gw_client = "10.0.0.254";
        let gw_server = "10.0.1.254";

        // Create namespaces
        run("ip", &["netns", "add", &self.ns_client]);
        run("ip", &["netns", "add", &self.ns_server]);

        // Client veth pair
        run(
            "ip",
            &[
                "link",
                "add",
                &self.veth_ch,
                "type",
                "veth",
                "peer",
                "name",
                &self.veth_c,
            ],
        );
        run(
            "ip",
            &["link", "set", &self.veth_c, "netns", &self.ns_client],
        );
        run(
            "ip",
            &[
                "addr",
                "add",
                &format!("{}/24", gw_client),
                "dev",
                &self.veth_ch,
            ],
        );
        run("ip", &["link", "set", &self.veth_ch, "up"]);

        run_in_ns(
            &self.ns_client,
            &[
                "ip",
                "addr",
                "add",
                &format!("{}/24", client_ip),
                "dev",
                &self.veth_c,
            ],
        );
        run_in_ns(&self.ns_client, &["ip", "link", "set", &self.veth_c, "up"]);
        run_in_ns(&self.ns_client, &["ip", "link", "set", "lo", "up"]);
        run_in_ns(
            &self.ns_client,
            &["ip", "route", "add", "default", "via", gw_client],
        );

        // Server veth pair
        run(
            "ip",
            &[
                "link",
                "add",
                &self.veth_sh,
                "type",
                "veth",
                "peer",
                "name",
                &self.veth_s,
            ],
        );
        run(
            "ip",
            &["link", "set", &self.veth_s, "netns", &self.ns_server],
        );
        run(
            "ip",
            &[
                "addr",
                "add",
                &format!("{}/24", gw_server),
                "dev",
                &self.veth_sh,
            ],
        );
        run("ip", &["link", "set", &self.veth_sh, "up"]);

        run_in_ns(
            &self.ns_server,
            &[
                "ip",
                "addr",
                "add",
                &format!("{}/24", server_ip),
                "dev",
                &self.veth_s,
            ],
        );
        run_in_ns(&self.ns_server, &["ip", "link", "set", &self.veth_s, "up"]);
        run_in_ns(&self.ns_server, &["ip", "link", "set", "lo", "up"]);
        run_in_ns(
            &self.ns_server,
            &["ip", "route", "add", "default", "via", gw_server],
        );

        run("sysctl", &["-qw", "net.ipv4.ip_forward=1"]);

        // Disable reverse path filtering so the kernel doesn't drop packets with
        // source IPs from the other subnet (effective rp_filter = max(all, iface))
        run("sysctl", &["-qw", "net.ipv4.conf.all.rp_filter=0"]);
        run(
            "sysctl",
            &[
                "-qw",
                &format!("net.ipv4.conf.{}.rp_filter=0", &self.veth_ch),
            ],
        );
        run(
            "sysctl",
            &[
                "-qw",
                &format!("net.ipv4.conf.{}.rp_filter=0", &self.veth_sh),
            ],
        );

        // Accept packets with local source addresses on both host-side interfaces.
        //
        // In redirect mode, XDP reverse-NATs return traffic on veth_sh: the source
        // IP is rewritten from the real server (e.g. 10.0.1.1) to the original
        // gateway address (e.g. 10.0.0.254) which is a LOCAL IP on veth_ch.
        // The kernel's fib_validate_source() does a reverse FIB lookup on the
        // source, finds RTN_LOCAL, and drops the packet as a "martian source"
        // unless accept_local=1 is set on the ingress interface.
        //
        //   Server 10.0.1.1:80 → SYN-ACK → [XDP on veth_sh: src → 10.0.0.254:8080]
        //   → XDP_PASS → kernel sees src=10.0.0.254 on veth_sh → martian drop!
        //
        // Setting accept_local=1 tells the kernel it's OK for a packet arriving
        // on veth_sh to carry a source IP that belongs to another local interface.
        run(
            "sysctl",
            &[
                "-qw",
                &format!("net.ipv4.conf.{}.accept_local=1", &self.veth_ch),
            ],
        );
        run(
            "sysctl",
            &[
                "-qw",
                &format!("net.ipv4.conf.{}.accept_local=1", &self.veth_sh),
            ],
        );

        // Warm up ARP
        let _ = Command::new("ip")
            .args([
                "netns",
                "exec",
                &self.ns_client,
                "ping",
                "-c",
                "1",
                "-W",
                "2",
                gw_client,
            ])
            .output();
        let _ = Command::new("ip")
            .args([
                "netns",
                "exec",
                &self.ns_server,
                "ping",
                "-c",
                "1",
                "-W",
                "2",
                gw_server,
            ])
            .output();
    }
}

impl Drop for TestEnvRedirect {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["netns", "del", &self.ns_client])
            .output();
        let _ = Command::new("ip")
            .args(["netns", "del", &self.ns_server])
            .output();
        let _ = Command::new("ip")
            .args(["link", "del", &self.veth_ch])
            .output();
        let _ = Command::new("ip")
            .args(["link", "del", &self.veth_sh])
            .output();
    }
}

fn run_in_ns(ns: &str, args: &[&str]) -> String {
    let mut full_args = vec!["netns", "exec", ns];
    full_args.extend_from_slice(args);
    run("ip", &full_args)
}

struct TorqueProcRedirect {
    child: Child,
}

impl TorqueProcRedirect {
    fn start(iface: &str, redirect_iface: &str, rules: &[&str]) -> Self {
        let binary = env!("CARGO_BIN_EXE_torque");
        let mut cmd = Command::new(binary);
        cmd.args([
            "run",
            "--iface",
            iface,
            "--redirect-iface",
            redirect_iface,
            "--skb-mode",
        ]);
        for rule in rules {
            cmd.args(["--rule", rule]);
        }
        cmd.env("RUST_LOG", "info");
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn torque: {}", e));

        thread::sleep(Duration::from_millis(1500));
        Self { child }
    }
}

impl Drop for TorqueProcRedirect {
    fn drop(&mut self) {
        let _ = unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        let _ = self.child.wait();
    }
}

fn start_udp_server_in_ns(ns: &str, bind_ip: &str, port: u16, timeout: f64) -> Child {
    let script = format!(
        "import socket,sys\n\
         s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n\
         s.settimeout({})\n\
         s.bind(('{}',{}))\n\
         try:\n\
         \tdata,_=s.recvfrom(4096)\n\
         \tsys.stdout.write(data.decode())\n\
         \tsys.exit(0)\n\
         except socket.timeout:\n\
         \tsys.exit(1)",
        timeout, bind_ip, port
    );
    Command::new("ip")
        .args(["netns", "exec", ns, "python3", "-c", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to start UDP server in ns")
}

fn send_udp_from_ns(ns: &str, src_ip: &str, dst_ip: &str, dst_port: u16, payload: &str) {
    let script = format!(
        "import socket\n\
         s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n\
         s.bind(('{}',0))\n\
         s.sendto(b'{}',('{}',{}))\n\
         s.close()",
        src_ip, payload, dst_ip, dst_port
    );
    let output = Command::new("ip")
        .args(["netns", "exec", ns, "python3", "-c", &script])
        .output()
        .expect("failed to send UDP from ns");
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("send_udp_from_ns failed: {}", stderr);
    }
}

fn start_tcp_echo_server_in_ns(ns: &str, bind_ip: &str, port: u16) -> Child {
    let script = format!(
        "import socket\n\
         s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)\n\
         s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.settimeout(10)\n\
         s.bind(('{}',{}))\n\
         s.listen(1)\n\
         try:\n\
         \tc,_=s.accept()\n\
         \tdata=c.recv(4096)\n\
         \tc.sendall(data)\n\
         \tc.close()\n\
         except socket.timeout:\n\
         \tpass\n\
         s.close()",
        bind_ip, port
    );
    Command::new("ip")
        .args(["netns", "exec", ns, "python3", "-c", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to start TCP echo server")
}

fn tcp_roundtrip_from_ns(
    ns: &str,
    src_ip: &str,
    dst_ip: &str,
    dst_port: u16,
    payload: &str,
) -> (bool, String) {
    let script = format!(
        "import socket,sys\n\
         s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)\n\
         s.settimeout(5)\n\
         s.bind(('{}',0))\n\
         try:\n\
         \ts.connect(('{}',{}))\n\
         \ts.sendall(b'{}')\n\
         \tdata=s.recv(4096)\n\
         \tsys.stdout.write(data.decode())\n\
         \ts.close()\n\
         \tsys.exit(0)\n\
         except Exception as e:\n\
         \tsys.stderr.write(str(e)+'\\n')\n\
         \tsys.exit(1)",
        src_ip, dst_ip, dst_port, payload
    );
    let output = Command::new("ip")
        .args(["netns", "exec", ns, "python3", "-c", &script])
        .output()
        .expect("failed to run TCP client");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    (output.status.success(), stdout)
}

// ── Test Cases ─────────────────────────────────────────────────────────

#[test]
#[ignore]
fn udp_forward_wildcard() {
    if !is_root() {
        return;
    }
    let env = TestEnv::new("fwd");
    env.setup();
    let _torque = TorqueProc::start_skb(&env.veth_xdp, &["8080:10.0.0.2:80/udp"]);
    env.warmup_arp();

    let server = start_udp_server(&env, TARGET_IP, 80, POSITIVE_TIMEOUT);
    thread::sleep(Duration::from_millis(100));
    send_udp(&env, CLIENT_IP, GATEWAY_IP, 8080, "HELLO");

    let (status, output) = wait_server(server);
    assert!(status.success(), "server did not receive packet");
    assert_eq!(output.trim(), "HELLO");
}

#[test]
#[ignore]
fn udp_forward_specific_bind() {
    if !is_root() {
        return;
    }
    let env = TestEnv::new("bind");
    env.setup();
    let _torque = TorqueProc::start_skb(&env.veth_xdp, &["10.0.0.254:8080:10.0.0.2:80/udp"]);
    env.warmup_arp();

    let server = start_udp_server(&env, TARGET_IP, 80, POSITIVE_TIMEOUT);
    thread::sleep(Duration::from_millis(100));
    send_udp(&env, CLIENT_IP, GATEWAY_IP, 8080, "BIND_TEST");

    let (status, output) = wait_server(server);
    assert!(status.success(), "server did not receive packet");
    assert_eq!(output.trim(), "BIND_TEST");
}

#[test]
#[ignore]
fn udp_forward_both_proto() {
    if !is_root() {
        return;
    }
    let env = TestEnv::new("both");
    env.setup();
    let _torque = TorqueProc::start_skb(&env.veth_xdp, &["8080:10.0.0.2:80/both"]);
    env.warmup_arp();

    let server = start_udp_server(&env, TARGET_IP, 80, POSITIVE_TIMEOUT);
    thread::sleep(Duration::from_millis(100));
    send_udp(&env, CLIENT_IP, GATEWAY_IP, 8080, "BOTH_PROTO");

    let (status, output) = wait_server(server);
    assert!(status.success(), "server did not receive packet");
    assert_eq!(output.trim(), "BOTH_PROTO");
}

#[test]
#[ignore]
fn udp_wrong_port() {
    if !is_root() {
        return;
    }
    let env = TestEnv::new("wport");
    env.setup();
    let _torque = TorqueProc::start_skb(&env.veth_xdp, &["8080:10.0.0.2:80/udp"]);
    env.warmup_arp();

    let server = start_udp_server(&env, TARGET_IP, 80, NEGATIVE_TIMEOUT);
    thread::sleep(Duration::from_millis(100));
    // Send to wrong port — should NOT be forwarded
    send_udp(&env, CLIENT_IP, GATEWAY_IP, 9999, "WRONG_PORT");

    let (status, _output) = wait_server(server);
    assert!(!status.success(), "server should NOT have received packet");
}

#[test]
#[ignore]
fn udp_proto_mismatch() {
    if !is_root() {
        return;
    }
    let env = TestEnv::new("proto");
    env.setup();
    // Rule is TCP-only, but we send UDP
    let _torque = TorqueProc::start_skb(&env.veth_xdp, &["8080:10.0.0.2:80/tcp"]);
    env.warmup_arp();

    let server = start_udp_server(&env, TARGET_IP, 80, NEGATIVE_TIMEOUT);
    thread::sleep(Duration::from_millis(100));
    send_udp(&env, CLIENT_IP, GATEWAY_IP, 8080, "PROTO_MISMATCH");

    let (status, _output) = wait_server(server);
    assert!(
        !status.success(),
        "server should NOT have received packet (proto mismatch)"
    );
}

#[test]
#[ignore]
fn icmp_passthrough() {
    if !is_root() {
        return;
    }
    let env = TestEnv::new("icmp");
    env.setup();
    let _torque = TorqueProc::start_skb(&env.veth_xdp, &["8080:10.0.0.2:80/udp"]);
    env.warmup_arp();

    // ICMP ping should pass through XDP (XDP_PASS for non-matching packets)
    let output = Command::new("ip")
        .args([
            "netns", "exec", &env.ns, "ping", "-c", "3", "-W", "2", GATEWAY_IP,
        ])
        .output()
        .expect("failed to run ping");
    assert!(
        output.status.success(),
        "ping failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("0% packet loss"),
        "expected 0% packet loss, got: {}",
        stdout
    );
}

#[test]
#[ignore]
fn multiple_rules() {
    if !is_root() {
        return;
    }
    let env = TestEnv::new("multi");
    env.setup();
    let _torque = TorqueProc::start_skb(
        &env.veth_xdp,
        &["8080:10.0.0.2:80/udp", "9090:10.0.0.2:90/udp"],
    );
    env.warmup_arp();

    // Start two servers on different ports
    let server1 = start_udp_server(&env, TARGET_IP, 80, POSITIVE_TIMEOUT);
    let server2 = start_udp_server(&env, TARGET_IP, 90, POSITIVE_TIMEOUT);
    thread::sleep(Duration::from_millis(100));

    send_udp(&env, CLIENT_IP, GATEWAY_IP, 8080, "RULE_ONE");
    send_udp(&env, CLIENT_IP, GATEWAY_IP, 9090, "RULE_TWO");

    let (status1, output1) = wait_server(server1);
    let (status2, output2) = wait_server(server2);

    assert!(status1.success(), "server1 did not receive packet");
    assert_eq!(output1.trim(), "RULE_ONE");
    assert!(status2.success(), "server2 did not receive packet");
    assert_eq!(output2.trim(), "RULE_TWO");
}

// ── Redirect Mode Tests ─────────────────────────────────────────────────

#[test]
#[ignore]
fn redirect_udp_forward() {
    if !is_root() {
        return;
    }
    let env = TestEnvRedirect::new("rudp");
    env.setup();

    // Rule: forward port 8080 on gateway to server 10.0.1.1:80
    let _torque = TorqueProcRedirect::start(&env.veth_ch, &env.veth_sh, &["8080:10.0.1.1:80/udp"]);

    let server = start_udp_server_in_ns(&env.ns_server, "10.0.1.1", 80, POSITIVE_TIMEOUT);
    thread::sleep(Duration::from_millis(200));
    send_udp_from_ns(
        &env.ns_client,
        "10.0.0.1",
        "10.0.0.254",
        8080,
        "REDIRECT_UDP",
    );

    let (status, output) = wait_server(server);
    assert!(
        status.success(),
        "server did not receive redirected UDP packet"
    );
    assert_eq!(output.trim(), "REDIRECT_UDP");
}

#[test]
#[ignore]
fn redirect_tcp_roundtrip() {
    if !is_root() {
        return;
    }
    let env = TestEnvRedirect::new("rtcp");
    env.setup();

    // Rule: forward port 8080 TCP to server 10.0.1.1:80
    let _torque = TorqueProcRedirect::start(&env.veth_ch, &env.veth_sh, &["8080:10.0.1.1:80/tcp"]);

    let _server = start_tcp_echo_server_in_ns(&env.ns_server, "10.0.1.1", 80);
    thread::sleep(Duration::from_millis(200));

    let (success, output) = tcp_roundtrip_from_ns(
        &env.ns_client,
        "10.0.0.1",
        "10.0.0.254",
        8080,
        "REDIRECT_TCP",
    );
    assert!(success, "TCP roundtrip failed through redirect");
    assert_eq!(output.trim(), "REDIRECT_TCP");
}

// ── Management CLI Tests ──────────────────────────────────────────────────

/// Run a torque management subcommand and return (success, stdout).
fn torque_cmd(args: &[&str]) -> (bool, String) {
    let binary = env!("CARGO_BIN_EXE_torque");
    let output = Command::new(binary)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run torque {:?}: {}", args, e));
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    (output.status.success(), stdout)
}

#[test]
#[ignore]
fn mgmt_show_initial_rules() {
    if !is_root() {
        return;
    }
    let env = TestEnv::new("mshow");
    env.setup();
    let sock = format!("/tmp/torque_test_{}.sock", "mshow");

    let _torque =
        TorqueProc::start_skb_with_sock(&env.veth_xdp, &["8080:10.0.0.2:80/udp"], Some(&sock));

    let (ok, stdout) = torque_cmd(&["show", "--sock", &sock]);
    assert!(ok, "torque show failed");
    assert!(
        stdout.contains("8080"),
        "expected port 8080 in output: {}",
        stdout
    );
    assert!(
        stdout.contains("10.0.0.2"),
        "expected target addr in output: {}",
        stdout
    );
    assert!(stdout.contains("UDP"), "expected UDP in output: {}", stdout);
}

#[test]
#[ignore]
fn mgmt_add_and_show() {
    if !is_root() {
        return;
    }
    let env = TestEnv::new("madd");
    env.setup();
    let sock = format!("/tmp/torque_test_{}.sock", "madd");

    let _torque =
        TorqueProc::start_skb_with_sock(&env.veth_xdp, &["8080:10.0.0.2:80/udp"], Some(&sock));

    // Add a new rule
    let (ok, stdout) = torque_cmd(&["add", "9090:10.0.0.2:90/tcp", "--sock", &sock]);
    assert!(ok, "torque add failed");
    assert!(
        stdout.to_lowercase().contains("added"),
        "expected 'added' in output: {}",
        stdout
    );

    // Verify it shows up
    let (ok, stdout) = torque_cmd(&["show", "--sock", &sock]);
    assert!(ok, "torque show failed");
    assert!(
        stdout.contains("9090"),
        "expected port 9090 in output: {}",
        stdout
    );
    assert!(stdout.contains("TCP"), "expected TCP in output: {}", stdout);
}

#[test]
#[ignore]
fn mgmt_add_and_delete() {
    if !is_root() {
        return;
    }
    let env = TestEnv::new("mdel");
    env.setup();
    let sock = format!("/tmp/torque_test_{}.sock", "mdel");

    let _torque =
        TorqueProc::start_skb_with_sock(&env.veth_xdp, &["8080:10.0.0.2:80/udp"], Some(&sock));

    // Delete the initial rule
    let (ok, stdout) = torque_cmd(&["del", "8080:10.0.0.2:80/udp", "--sock", &sock]);
    assert!(ok, "torque del failed");
    assert!(
        stdout.to_lowercase().contains("deleted"),
        "expected 'deleted' in output: {}",
        stdout
    );

    // Verify it's gone
    let (ok, stdout) = torque_cmd(&["show", "--sock", &sock]);
    assert!(ok, "torque show failed");
    assert!(
        stdout.contains("No active rules"),
        "expected empty rules: {}",
        stdout
    );
}

#[test]
#[ignore]
fn mgmt_add_invalid_rule() {
    if !is_root() {
        return;
    }
    let env = TestEnv::new("mbad");
    env.setup();
    let sock = format!("/tmp/torque_test_{}.sock", "mbad");

    let _torque =
        TorqueProc::start_skb_with_sock(&env.veth_xdp, &["8080:10.0.0.2:80/udp"], Some(&sock));

    // Try to add a malformed rule
    let (ok, _stdout) = torque_cmd(&["add", "not-a-rule", "--sock", &sock]);
    assert!(!ok, "torque add should fail for invalid rule");
}
