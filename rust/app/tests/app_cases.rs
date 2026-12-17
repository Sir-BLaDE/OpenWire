// Automatically skipped cases: []
#[test]
fn recorded_cases() {
    trycmd::TestCases::new()
        .register_bin(
            "service",
            std::path::Path::new(env!("CARGO_BIN_EXE_openwire-service")),
        )
        .case("../app-cases/*.toml");
}
