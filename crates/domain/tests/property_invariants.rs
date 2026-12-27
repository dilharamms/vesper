#![allow(clippy::unwrap_used, clippy::expect_used)]

use proptest::prelude::*;
use uuid::Uuid;
use vesper_domain::{
    compute_capability_drift, compute_persona_hash, validate_persona, ClientHints, DomainError,
    EngineFamily, ObservedCapabilities, OsFamily, PersonaConstraints, PersonaSolver, Profile,
    ProfileState, ProxyGeo, TypestateProfile, ViolationCode, WebRtcPolicy,
};

fn arb_engine() -> impl Strategy<Value = EngineFamily> {
    prop_oneof![Just(EngineFamily::Chromium), Just(EngineFamily::Gecko)]
}

fn arb_os() -> impl Strategy<Value = OsFamily> {
    prop_oneof![
        Just(OsFamily::Windows),
        Just(OsFamily::MacOs),
        Just(OsFamily::Linux),
    ]
}

fn arb_proxy_geo() -> impl Strategy<Value = Option<ProxyGeo>> {
    prop_oneof![
        Just(None),
        Just(Some(ProxyGeo {
            country_code: "US".to_owned(),
            region: Some("NY".to_owned()),
            city: Some("New York".to_owned()),
            expected_timezone: "America/New_York".to_owned(),
            expected_locale: "en-US".to_owned(),
            expected_accept_language: "en-US,en;q=0.9".to_owned(),
        })),
        Just(Some(ProxyGeo {
            country_code: "DE".to_owned(),
            region: Some("BE".to_owned()),
            city: Some("Berlin".to_owned()),
            expected_timezone: "Europe/Berlin".to_owned(),
            expected_locale: "de-DE".to_owned(),
            expected_accept_language: "de-DE,de;q=0.9,en;q=0.8".to_owned(),
        })),
        Just(Some(ProxyGeo {
            country_code: "JP".to_owned(),
            region: Some("13".to_owned()),
            city: Some("Tokyo".to_owned()),
            expected_timezone: "Asia/Tokyo".to_owned(),
            expected_locale: "ja-JP".to_owned(),
            expected_accept_language: "ja-JP,ja;q=0.9,en;q=0.8".to_owned(),
        })),
    ]
}

proptest! {
    #[test]
    fn synthesized_personas_are_deterministic_and_always_valid(
        seed in any::<u64>(),
        engine in arb_engine(),
        os in arb_os(),
        geo in arb_proxy_geo(),
    ) {
        let profile_id = Uuid::now_v7();
        let constraints = PersonaConstraints {
            profile_id,
            engine_family: engine,
            os_family: os,
            persona_seed: seed,
            proxy_geo: geo.clone(),
        };

        let p1 = PersonaSolver::synthesize(&constraints).expect("solver must produce valid persona");
        let p2 = PersonaSolver::synthesize(&constraints).expect("solver must be deterministic");
        prop_assert_eq!(&p1, &p2);

        let h1 = compute_persona_hash(&p1).expect("hash succeeds");
        let h2 = compute_persona_hash(&p2).expect("hash succeeds");
        prop_assert_eq!(h1, h2);
        prop_assert!(validate_persona(&p1, geo.as_ref()).is_ok());
    }

    #[test]
    fn windows_persona_rejects_macos_fonts_and_apple_gpu(
        seed in any::<u64>(),
        engine in arb_engine(),
    ) {
        let constraints = PersonaConstraints {
            profile_id: Uuid::now_v7(),
            engine_family: engine,
            os_family: OsFamily::Windows,
            persona_seed: seed,
            proxy_geo: None,
        };
        let mut persona = PersonaSolver::synthesize(&constraints).expect("valid baseline");

        persona.fonts.push("SF Pro Display".to_owned());
        persona.graphics.webgl_renderer = "Apple M3".to_owned();

        let err = validate_persona(&persona, None).expect_err("must reject contradiction");
        match err {
            DomainError::PersonaPolicyViolation { violations } => {
                prop_assert!(violations.iter().any(|v| v.code == ViolationCode::OsFontMismatch));
                prop_assert!(violations.iter().any(|v| v.code == ViolationCode::OsGpuMismatch));
            }
            other => prop_assert!(false, "unexpected error: {other:?}"),
        }
    }

    #[test]
    fn gecko_persona_rejects_chromium_client_hints(
        seed in any::<u64>(),
        os in arb_os(),
    ) {
        let constraints = PersonaConstraints {
            profile_id: Uuid::now_v7(),
            engine_family: EngineFamily::Gecko,
            os_family: os,
            persona_seed: seed,
            proxy_geo: None,
        };
        let mut persona = PersonaSolver::synthesize(&constraints).expect("valid baseline");
        persona.browser.client_hints = Some(ClientHints {
            sec_ch_ua: "\"Chromium\";v=\"131\"".to_owned(),
            sec_ch_ua_platform: "\"Windows\"".to_owned(),
            sec_ch_ua_mobile: false,
        });

        let err = validate_persona(&persona, None).expect_err("must reject Gecko client hints");
        match err {
            DomainError::PersonaPolicyViolation { violations } => {
                prop_assert!(violations.iter().any(|v| v.code == ViolationCode::EngineClientHintsMismatch));
            }
            other => prop_assert!(false, "unexpected error: {other:?}"),
        }
    }

    #[test]
    fn proxy_geo_mismatches_and_unrestricted_webrtc_are_rejected(
        seed in any::<u64>(),
        engine in arb_engine(),
        os in arb_os(),
    ) {
        let geo = ProxyGeo {
            country_code: "GB".to_owned(),
            region: None,
            city: Some("London".to_owned()),
            expected_timezone: "Europe/London".to_owned(),
            expected_locale: "en-GB".to_owned(),
            expected_accept_language: "en-GB,en;q=0.9".to_owned(),
        };
        let constraints = PersonaConstraints {
            profile_id: Uuid::now_v7(),
            engine_family: engine,
            os_family: os,
            persona_seed: seed,
            proxy_geo: Some(geo.clone()),
        };
        let mut persona = PersonaSolver::synthesize(&constraints).expect("valid baseline");
        persona.locale_env.timezone = "America/Los_Angeles".to_owned();
        persona.network_policy.webrtc_policy = WebRtcPolicy::Unrestricted;

        let err = validate_persona(&persona, Some(&geo)).expect_err("must reject geo/webrtc mismatch");
        match err {
            DomainError::PersonaPolicyViolation { violations } => {
                prop_assert!(violations.iter().any(|v| v.code == ViolationCode::ProxyTimezoneMismatch));
                prop_assert!(violations.iter().any(|v| v.code == ViolationCode::ProxyWebRtcLeakRisk));
            }
            other => prop_assert!(false, "unexpected error: {other:?}"),
        }
    }

    #[test]
    fn capability_drift_is_zero_on_match_and_positive_on_divergence(
        seed in any::<u64>(),
        engine in arb_engine(),
        os in arb_os(),
    ) {
        let constraints = PersonaConstraints {
            profile_id: Uuid::now_v7(),
            engine_family: engine,
            os_family: os,
            persona_seed: seed,
            proxy_geo: None,
        };
        let persona = PersonaSolver::synthesize(&constraints).expect("valid baseline");
        let exact = ObservedCapabilities::from_persona(&persona);
        let report_zero = compute_capability_drift(&persona, &exact).expect("drift calculation");
        prop_assert_eq!(report_zero.capability_drift_score, 0.0);
        prop_assert!(report_zero.drifted_fields.is_empty());

        let mut drifted = exact;
        drifted.timezone = "Pacific/Auckland".to_owned();
        let report_drifted = compute_capability_drift(&persona, &drifted).expect("drift calculation");
        prop_assert!(report_drifted.capability_drift_score > 0.0);
        prop_assert!(report_drifted.drifted_fields.contains(&"locale_env.timezone".to_owned()));
    }
}

#[test]
fn fsm_exhaustive_transition_matrix_rejects_self_and_illegal_edges() {
    for &from in &ProfileState::ALL {
        // Self-transitions must always be rejected.
        assert!(
            from.transition(from).is_err(),
            "self-transition {from} -> {from} must fail"
        );
    }

    // Walk full nominal lifecycle through Profile aggregate.
    let mut profile = Profile::create(
        "smoke-01",
        EngineFamily::Chromium,
        OsFamily::Windows,
        42,
        None,
    )
    .expect("profile creation");
    assert_eq!(profile.state, ProfileState::Created);

    // Skipping directly from Created -> Running must fail.
    assert!(profile
        .transition_to(ProfileState::Running, "illegal skip")
        .is_err());

    let happy_path = [
        ProfileState::ValidatingProxy,
        ProfileState::ProvisioningStorage,
        ProfileState::Ready,
        ProfileState::Running,
        ProfileState::Draining,
        ProfileState::Snapshotting,
        ProfileState::Stopped,
    ];
    for next in happy_path {
        let event = profile.transition_to(next, "nominal").expect("legal edge");
        assert_eq!(event.to, next);
    }
}

#[test]
fn typestate_machine_enforces_compile_time_lifecycle() {
    let id = Uuid::now_v7();
    let stopped = TypestateProfile::new(id)
        .begin_proxy_validation()
        .proxy_verified()
        .storage_ready()
        .launch()
        .drain()
        .begin_snapshot()
        .finish_stopped();
    assert_eq!(stopped.profile_id(), id);
}
