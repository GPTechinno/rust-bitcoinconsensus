extern crate cc;

use std::env;

fn main() {
    // Check whether we can use 64-bit compilation
    let use_64bit_compilation = if env::var("CARGO_CFG_TARGET_POINTER_WIDTH").unwrap() == "64" {
        let check = cc::Build::new()
            .file("depend/check_uint128_t.c")
            .cargo_metadata(false)
            .try_compile("check_uint128_t")
            .is_ok();
        if !check {
            println!("cargo:warning=Compiling in 32-bit mode on a 64-bit architecture due to lack of uint128_t support.");
        }
        check
    } else {
        false
    };
    let target = env::var("TARGET").expect("TARGET was not set");
    // The precomputed tables of signature verification: 2^(w-2) points of 64 bytes, twice (1 MiB
    // at the default 15, 8 KiB at 8), which a microcontroller's flash may not hold.
    println!("cargo:rerun-if-env-changed=BITCOINCONSENSUS_ECMULT_WINDOW_SIZE");
    let window = env::var("BITCOINCONSENSUS_ECMULT_WINDOW_SIZE").unwrap_or_else(|_| "15".into());
    let is_big_endian = env::var("CARGO_CFG_TARGET_ENDIAN").expect("No endian is set") == "big";
    let mut base_config = cc::Build::new();
    base_config
        .include("depend/bitcoin/src/secp256k1/include")
        .define("__STDC_FORMAT_MACROS", None)
        .flag_if_supported("-Wno-implicit-fallthrough");

    if target.contains("windows") {
        base_config.define("WIN32", "1");
    }
    // newlib (arm-none-eabi) makes int32_t a long, which Bitcoin Core's serialization overloads
    // do not take for an int: make it an int, as everywhere else.
    if target.ends_with("-none-eabi") || target.ends_with("-none-eabihf") {
        base_config
            .flag("-U__INT32_TYPE__")
            .define("__INT32_TYPE__", "int")
            .flag("-U__UINT32_TYPE__")
            .define("__UINT32_TYPE__", "unsigned int");
    }

    let mut secp_config = base_config.clone();
    let mut consensus_config = base_config;

    // **Secp256k1**
    if !cfg!(feature = "external-secp") {
        secp_config
            .include("depend/bitcoin/src/secp256k1/include")
            .include("depend/bitcoin/src/secp256k1/src")
            .flag_if_supported("-Wno-unused-function") // some ecmult stuff is defined but not used upstream
            .define("ECMULT_WINDOW_SIZE", window.as_str())
            .define("ECMULT_GEN_PREC_BITS", "4")
            .define("ENABLE_MODULE_SCHNORRSIG", "1")
            .define("ENABLE_MODULE_EXTRAKEYS", "1")
            // Technically libconsensus doesn't require the ellswift and recovery features, but
            // `pubkey.cpp` does.
            .define("ENABLE_MODULE_ELLSWIFT", "1")
            .define("ENABLE_MODULE_RECOVERY", "1")
            .file("depend/bitcoin/src/secp256k1/src/precomputed_ecmult_gen.c")
            .file("depend/bitcoin/src/secp256k1/src/precomputed_ecmult.c")
            .file("depend/bitcoin/src/secp256k1/src/secp256k1.c");

        if is_big_endian {
            secp_config.define("WORDS_BIGENDIAN", "1");
        }

        if use_64bit_compilation {
            secp_config
                .define("USE_FIELD_5X52", "1")
                .define("USE_SCALAR_4X64", "1")
                .define("HAVE___INT128", "1");
        } else {
            secp_config.define("USE_FIELD_10X26", "1").define("USE_SCALAR_8X32", "1");
            // libsecp256k1's ARMv7 assembly for the field's multiplication and squaring, on
            // request: it needs ARMv7's long multiply-accumulates (Thumb-2 or ARM state)
            println!("cargo:rerun-if-env-changed=BITCOINCONSENSUS_ARM_ASM");
            let arm_asm = env::var("BITCOINCONSENSUS_ARM_ASM").is_ok_and(|v| v == "1");
            let armv7 = env::var("TARGET")
                .is_ok_and(|t| t.starts_with("thumbv7") || t.starts_with("armv7"));
            if arm_asm {
                assert!(armv7, "BITCOINCONSENSUS_ARM_ASM needs an ARMv7 target");
                secp_config
                    .define("USE_EXTERNAL_ASM", "1")
                    .file("depend/bitcoin/src/secp256k1/src/asm/field_10x26_arm.s");
            }
        }

        secp_config.compile("libsecp256k1.a");
    }

    let tool = consensus_config.get_compiler();
    if tool.is_like_msvc() {
        consensus_config.flag("/std:c++17").flag("/wd4100");
    } else if tool.is_like_clang() || tool.is_like_gnu() {
        consensus_config.flag("-std=c++17").flag("-Wno-unused-parameter");
    }

    consensus_config
        .cpp(true)
        .include("depend/bitcoin/src")
        .include("depend/bitcoin/src/secp256k1/include")
        .file("depend/bitcoin/src/util/strencodings.cpp")
        .file("depend/bitcoin/src/uint256.cpp")
        .file("depend/bitcoin/src/pubkey.cpp")
        .file("depend/bitcoin/src/hash.cpp")
        .file("depend/bitcoin/src/primitives/transaction.cpp")
        .file("depend/bitcoin/src/crypto/ripemd160.cpp")
        .file("depend/bitcoin/src/crypto/sha1.cpp")
        .file("depend/bitcoin/src/crypto/sha256.cpp")
        .file("depend/bitcoin/src/crypto/sha512.cpp")
        .file("depend/bitcoin/src/crypto/hmac_sha512.cpp")
        .file("depend/bitcoin/src/script/bitcoinconsensus.cpp")
        .file("depend/bitcoin/src/script/interpreter.cpp")
        .file("depend/bitcoin/src/script/script.cpp")
        .file("depend/bitcoin/src/script/script_error.cpp")
        .file("depend/verify_transaction.cpp")
        .compile("libbitcoinconsensus.a");
}
