//! CLI entrypoint for `os-native-gui`: native Linux desktop windowing host for `os-native`
//! (`--mode desktop|rootless`, `wgpu` + `Software2d` pixel surfaces, #148).

#[cfg(target_arch = "wasm32")]
compile_error!(
    "os-native-gui is strictly native-only and MUST NEVER be compiled for wasm32 targets"
);

#[cfg(not(target_arch = "wasm32"))]
use os_native_gui::{NativeGuiCliConfig, run_native_gui};

#[cfg(not(target_arch = "wasm32"))]
fn usage() -> &'static str {
    "os-native-gui — Native Linux desktop windowing host for os-native (Boundary::Gui v1)\n\n\
     USAGE:\n\
       os-native-gui run --bundle <DIR> --state <DIR> (--trust <EXTERNAL_TRUST_JSON> | --allow-unsigned-dev) [OPTIONS]\n\n\
     OPTIONS:\n\
       --mode <desktop|rootless>          Windowing mode (default: rootless)\n\
       --pixel-backend <auto|wgpu|software> Pixel renderer preference (default: auto)\n\
       --viewport <WxH>                   Initial viewport size (default: 1280x800)\n\
       --root <cowfs|ephemeral>           Root storage mode (default: cowfs)\n\
       --user <NAME>                      Default local user (default: root)\n\
       --volatile                         Enable systemd.volatile=yes ephemeral /etc upper\n\
       --boot-timeout <SECS>              Stage 2 boot timeout in seconds (default: 30)\n\
       --launch <CMD>                     Launch a guest GUI command after compositor starts (repeatable)\n\
       --keep-alive                       Do not exit automatically when the last rootless window closes\n"
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", usage());
        return;
    }

    let rest = if args[0] == "run" {
        &args[1..]
    } else {
        eprintln!(
            "os-native-gui: unknown subcommand '{}'\n\n{}",
            args[0],
            usage()
        );
        std::process::exit(1);
    };

    let cfg = match NativeGuiCliConfig::parse_args(rest) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("os-native-gui: {e}\n\n{}", usage());
            std::process::exit(1);
        }
    };

    if let Err(e) = run_native_gui(cfg) {
        eprintln!("os-native-gui: {e}");
        std::process::exit(1);
    }
}

#[cfg(target_arch = "wasm32")]
fn main() {}
