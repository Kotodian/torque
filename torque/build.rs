fn main() {
    aya_build::build_ebpf(
        [aya_build::Package {
            name: "torque-ebpf",
            root_dir: "../torque-ebpf",
            ..Default::default()
        }],
        aya_build::Toolchain::default(),
    )
    .expect("Failed to build eBPF program");
}
