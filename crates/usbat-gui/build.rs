use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/app.rc");
    println!("cargo:rerun-if-changed=assets/app.manifest");
    println!("cargo:rerun-if-changed=assets/usbat_v3.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let assets_dir = manifest_dir.join("assets");
    let rc_path = assets_dir.join("app.rc");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_env == "msvc" {
        let res_path = out_dir.join("app_res.res");
        let status = Command::new("rc.exe")
            .arg("/nologo")
            .arg("/I")
            .arg(&assets_dir)
            .arg("/fo")
            .arg(&res_path)
            .arg(&rc_path)
            .status()
            .expect("Failed to execute rc.exe for USBAnToan_v3 resources");
        assert!(status.success(), "rc.exe failed with status: {status}");
        println!("cargo:rustc-link-arg={}", res_path.display());
    } else {
        let obj_path = out_dir.join("app_res.o");
        let windres = find_windres();
        let status = Command::new(&windres)
            .arg("-O")
            .arg("coff")
            .arg("-F")
            .arg("pe-x86-64")
            .arg("-I")
            .arg(&assets_dir)
            .arg(&rc_path)
            .arg("-o")
            .arg(&obj_path)
            .status()
            .unwrap_or_else(|e| panic!("Failed to execute {windres} for USBAnToan_v3 resources: {e}"));
        assert!(status.success(), "{windres} failed with status: {status}");
        println!("cargo:rustc-link-arg={}", obj_path.display());
    }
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
