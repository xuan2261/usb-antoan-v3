use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/cli.rc");
    println!("cargo:rerun-if-changed=assets/cli.manifest");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let assets_dir = manifest_dir.join("assets");
    let rc_path = assets_dir.join("cli.rc");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_env == "msvc" {
        let res_path = out_dir.join("cli_res.res");
        let rc_exe = find_rc();
        let status = Command::new(&rc_exe)
            .arg("/nologo")
            .arg("/I")
            .arg(&assets_dir)
            .arg("/fo")
            .arg(&res_path)
            .arg(&rc_path)
            .status()
            .unwrap_or_else(|e| panic!("Failed to execute {rc_exe} for usbat-cli resources: {e}"));
        assert!(status.success(), "{rc_exe} failed with status: {status}");
        println!("cargo:rustc-link-arg-bins={}", res_path.display());
        println!("cargo:rustc-link-arg-bins=/TSAWARE");
    } else {
        let obj_path = out_dir.join("cli_res.o");
        let windres = find_windres();
        let pe_format = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
            Ok("x86") => "pe-i386",
            _ => "pe-x86-64",
        };
        let status = Command::new(&windres)
            .arg("-O")
            .arg("coff")
            .arg("-F")
            .arg(pe_format)
            .arg("-I")
            .arg(&assets_dir)
            .arg(&rc_path)
            .arg("-o")
            .arg(&obj_path)
            .status()
            .unwrap_or_else(|e| panic!("Failed to execute {windres} for usbat-cli resources: {e}"));
        assert!(status.success(), "{windres} failed with status: {status}");
        println!("cargo:rustc-link-arg-bins={}", obj_path.display());
    }
}

fn find_rc() -> String {
    if let Ok(explicit) = env::var("RC") {
        if !explicit.trim().is_empty() {
            return explicit;
        }
    }
    if Command::new("rc.exe")
        .arg("/?")
        .output()
        .is_ok()
    {
        return "rc.exe".to_string();
    }
    let kits_bin = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = std::fs::read_dir(&kits_bin) {
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for ver_dir in versions {
            let candidate = ver_dir.join("x64").join("rc.exe");
            if candidate.is_file() {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }
    "rc.exe".to_string()
}

fn find_windres() -> String {
    if let Ok(explicit) = env::var("WINDRES") {
        if !explicit.trim().is_empty() {
            return explicit;
        }
    }
    for candidate in ["x86_64-w64-mingw32-windres", "windres"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return candidate.to_string();
        }
    }
    "x86_64-w64-mingw32-windres".to_string()
}
