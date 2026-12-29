use std::{env, fs, path::PathBuf};

// SSRI supplies the State script hash, but no executing lock script.
const TESTNET_PROCESS_CODE_HASH: &str =
    "9efaaa094bdbdc463813d26c82021a2bcc2fc9cf886a3c2cfd04612e44c5f16d";

fn main() {
    println!("cargo:rerun-if-env-changed=CID_PROCESS_EXAMPLE_CODE_HASH");
    let hash = match env::var("CID_PROCESS_EXAMPLE_CODE_HASH") {
        Ok(hash) => hash,
        Err(env::VarError::NotPresent) => TESTNET_PROCESS_CODE_HASH.to_owned(),
        Err(env::VarError::NotUnicode(_)) => panic!("Process code hash must be Unicode"),
    };
    let hex = hash.strip_prefix("0x").unwrap_or(&hash);
    assert!(
        hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "expected a 32-byte Process code hash"
    );
    let bytes = std::array::from_fn::<_, 32, _>(|i| {
        u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("invalid Process code hash")
    });
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("process_code_hash"), bytes).unwrap();

    println!("cargo:rerun-if-env-changed=CID_PROCESS_EXAMPLE_HASH_TYPE");
    let hash_type = match env::var("CID_PROCESS_EXAMPLE_HASH_TYPE").as_deref() {
        Err(env::VarError::NotPresent) | Ok("type") => 1,
        Ok("data") => 0,
        Ok("data1") => 2,
        Ok("data2") => 4,
        _ => panic!("expected type, data, data1, or data2"),
    };
    fs::write(out.join("process_hash_type"), [hash_type]).unwrap();
}
