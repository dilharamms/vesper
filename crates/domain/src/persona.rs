use crate::error::{DomainError, PolicyViolation, ViolationCode};
use rand::seq::SliceRandom;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

/// Immutable schema version for Persona v1 (`schemas/jsonschema/persona_v1.json`).
pub const SCHEMA_VERSION_V1: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineFamily {
    Chromium,
    Gecko,
}

impl EngineFamily {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chromium => "chromium",
            Self::Gecko => "gecko",
        }
    }
}

impl fmt::Display for EngineFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EngineFamily {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "chromium" => Ok(Self::Chromium),
            "gecko" => Ok(Self::Gecko),
            other => Err(DomainError::InvalidProfileName(format!(
                "unsupported engine family '{other}', expected 'chromium' or 'gecko'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    Windows,
    MacOs,
    Linux,
}

impl OsFamily {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::MacOs => "macos",
            Self::Linux => "linux",
        }
    }
}

impl fmt::Display for OsFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OsFamily {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "windows" => Ok(Self::Windows),
            "macos" => Ok(Self::MacOs),
            "linux" => Ok(Self::Linux),
            other => Err(DomainError::InvalidProfileName(format!(
                "unsupported os family '{other}', expected 'windows', 'macos', or 'linux'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CpuArch {
    X86_64,
    Arm64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebRtcPolicy {
    DisableNonProxiedUdp,
    ProxyOnly,
    DefaultPublicInterfaceOnly,
    Unrestricted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotMode {
    Persist,
    Ephemeral,
    ResetToCleanBaseline,
}

impl SnapshotMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Persist => "persist",
            Self::Ephemeral => "ephemeral",
            Self::ResetToCleanBaseline => "reset_to_clean_baseline",
        }
    }
}

impl fmt::Display for SnapshotMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SnapshotMode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().replace('-', "_").as_str() {
            "persist" => Ok(Self::Persist),
            "ephemeral" => Ok(Self::Ephemeral),
            "reset_to_clean_baseline" => Ok(Self::ResetToCleanBaseline),
            other => Err(DomainError::InvalidProfileName(format!(
                "unsupported snapshot mode '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsProfile {
    pub family: OsFamily,
    pub version: String,
    pub kernel: String,
    pub platform: String,
    pub architecture: CpuArch,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub cpu_cores: u8,
    pub device_memory_gb: u8,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub device_scale_factor: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphicsProfile {
    pub gpu_vendor: String,
    pub webgl_vendor: String,
    pub webgl_renderer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHints {
    pub sec_ch_ua: String,
    pub sec_ch_ua_platform: String,
    pub sec_ch_ua_mobile: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserProfile {
    pub major_version: u32,
    pub user_agent: String,
    pub client_hints: Option<ClientHints>,
    pub extension_manifest_version: u8,
    pub gecko_extension_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocaleEnv {
    pub timezone: String,
    pub locale: String,
    pub accept_language: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    pub webrtc_policy: WebRtcPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsProfile {
    pub ja4_fingerprint: String,
    pub alpn: Vec<String>,
}

/// Geographic & locale expectations derived from the assigned proxy exit node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyGeo {
    pub country_code: String,
    pub region: Option<String>,
    pub city: Option<String>,
    pub expected_timezone: String,
    pub expected_locale: String,
    pub expected_accept_language: String,
}

impl ProxyGeo {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.country_code.len() != 2
            || !self.country_code.chars().all(|c| c.is_ascii_uppercase())
        {
            return Err(DomainError::InvalidProxyGeo(format!(
                "country_code must be ISO-3166-1 alpha-2 uppercase, got '{}'",
                self.country_code
            )));
        }
        if self.expected_timezone.trim().is_empty() || !self.expected_timezone.contains('/') {
            return Err(DomainError::InvalidProxyGeo(format!(
                "expected_timezone must be an IANA zone (e.g. America/New_York), got '{}'",
                self.expected_timezone
            )));
        }
        if self.expected_locale.trim().len() < 2 {
            return Err(DomainError::InvalidProxyGeo(format!(
                "expected_locale is invalid: '{}'",
                self.expected_locale
            )));
        }
        if self.expected_accept_language.trim().len() < 2 {
            return Err(DomainError::InvalidProxyGeo(format!(
                "expected_accept_language is invalid: '{}'",
                self.expected_accept_language
            )));
        }
        Ok(())
    }
}

/// Complete, schema-versioned browser persona produced by the CSP solver.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Persona {
    pub schema_version: u32,
    pub profile_id: Uuid,
    pub engine_family: EngineFamily,
    pub persona_seed: u64,
    pub os: OsProfile,
    pub hardware: HardwareProfile,
    pub graphics: GraphicsProfile,
    pub fonts: Vec<String>,
    pub browser: BrowserProfile,
    pub locale_env: LocaleEnv,
    pub network_policy: NetworkPolicy,
    pub tls_profile: TlsProfile,
}

/// Input constraints for deterministic DAG/CSP persona synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaConstraints {
    pub profile_id: Uuid,
    pub engine_family: EngineFamily,
    pub os_family: OsFamily,
    pub persona_seed: u64,
    pub proxy_geo: Option<ProxyGeo>,
}

/// Deterministic Constraint Satisfaction (CSP) Persona Solver.
///
/// Traverses a fixed DAG (`OS -> Kernel/Arch -> GPU/WebGL -> Fonts -> Engine/UA/CH ->
/// Hardware -> Locale/Geo/WebRTC -> TLS/JA4`) using a seeded `ChaCha8Rng` so attributes
/// are strictly mutually consistent and reproducible.
#[derive(Debug, Clone, Copy)]
pub struct PersonaSolver;

impl PersonaSolver {
    /// Synthesize a guaranteed-consistent [`Persona`] and run hard-invariant verification.
    pub fn synthesize(constraints: &PersonaConstraints) -> Result<Persona, DomainError> {
        if let Some(geo) = &constraints.proxy_geo {
            geo.validate()?;
        }

        let mut rng = ChaCha8Rng::seed_from_u64(constraints.persona_seed);

        // Node 1: OS -> Kernel / Platform / Architecture
        let os = synthesize_os(constraints.os_family, &mut rng);

        // Node 2: (OS, Arch) -> GPU / WebGL
        let graphics = synthesize_graphics(&os, &mut rng);

        // Node 3: OS -> Coherent Font Stack (zero cross-OS leakage)
        let fonts = synthesize_fonts(os.family, &mut rng);

        // Node 4: (OS, Engine) -> Browser UA, Client Hints, Extension Manifest Rules
        let browser = synthesize_browser(constraints.engine_family, &os, &mut rng);

        // Node 5: OS -> Hardware (CPU, Memory, Viewport, Scale Factor)
        let hardware = synthesize_hardware(os.family, &mut rng);

        // Node 6: ProxyGeo -> Timezone, Locale, Accept-Language, WebRTC Policy
        let (locale_env, network_policy) =
            synthesize_locale_and_network(constraints.proxy_geo.as_ref());

        // Node 7: (Engine, OS) -> TLS / JA4 Profile
        let tls_profile = synthesize_tls(constraints.engine_family);

        let persona = Persona {
            schema_version: SCHEMA_VERSION_V1,
            profile_id: constraints.profile_id,
            engine_family: constraints.engine_family,
            persona_seed: constraints.persona_seed,
            os,
            hardware,
            graphics,
            fonts,
            browser,
            locale_env,
            network_policy,
            tls_profile,
        };

        // Post-condition: solver output MUST satisfy all hard CSP invariants.
        validate_persona(&persona, constraints.proxy_geo.as_ref())?;
        Ok(persona)
    }
}

fn pick<'a, T>(items: &'a [T], rng: &mut ChaCha8Rng) -> &'a T {
    // All static catalogs are non-empty; fallback index 0 is unreachable for non-empty slices.
    items.choose(rng).unwrap_or(&items[0])
}

fn synthesize_os(family: OsFamily, rng: &mut ChaCha8Rng) -> OsProfile {
    match family {
        OsFamily::Windows => {
            let versions = [
                ("10.0.19045", "Windows NT 10.0; Win64; x64"),
                ("10.0.22631", "Windows NT 10.0; Win64; x64"),
                ("10.0.26100", "Windows NT 10.0; Win64; x64"),
            ];
            let (version, kernel) = *pick(&versions, rng);
            OsProfile {
                family: OsFamily::Windows,
                version: version.to_owned(),
                kernel: kernel.to_owned(),
                platform: "Win32".to_owned(),
                architecture: CpuArch::X86_64,
            }
        }
        OsFamily::MacOs => {
            let variants = [
                ("14.6.1", "Darwin 23.6.0", CpuArch::Arm64),
                ("15.1.1", "Darwin 24.1.0", CpuArch::Arm64),
                ("14.5", "Darwin 23.5.0", CpuArch::X86_64),
            ];
            let (version, kernel, arch) = *pick(&variants, rng);
            OsProfile {
                family: OsFamily::MacOs,
                version: version.to_owned(),
                kernel: kernel.to_owned(),
                platform: "MacIntel".to_owned(),
                architecture: arch,
            }
        }
        OsFamily::Linux => {
            let variants = [
                ("Ubuntu 24.04", "Linux 6.8.0-49-generic"),
                ("Debian 12", "Linux 6.1.0-27-amd64"),
                ("Fedora 41", "Linux 6.11.8-300.fc41.x86_64"),
            ];
            let (version, kernel) = *pick(&variants, rng);
            OsProfile {
                family: OsFamily::Linux,
                version: version.to_owned(),
                kernel: kernel.to_owned(),
                platform: "Linux x86_64".to_owned(),
                architecture: CpuArch::X86_64,
            }
        }
    }
}

fn synthesize_graphics(os: &OsProfile, rng: &mut ChaCha8Rng) -> GraphicsProfile {
    match (os.family, os.architecture) {
        (OsFamily::Windows, _) => {
            let gpus = [
                (
                    "NVIDIA",
                    "Google Inc. (NVIDIA)",
                    "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
                ),
                (
                    "NVIDIA",
                    "Google Inc. (NVIDIA)",
                    "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
                ),
                (
                    "Intel",
                    "Google Inc. (Intel)",
                    "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)",
                ),
                (
                    "AMD",
                    "Google Inc. (AMD)",
                    "ANGLE (AMD, AMD Radeon RX 6700 XT Direct3D11 vs_5_0 ps_5_0, D3D11)",
                ),
            ];
            let (vendor, webgl_vendor, renderer) = *pick(&gpus, rng);
            GraphicsProfile {
                gpu_vendor: vendor.to_owned(),
                webgl_vendor: webgl_vendor.to_owned(),
                webgl_renderer: renderer.to_owned(),
            }
        }
        (OsFamily::MacOs, CpuArch::Arm64) => {
            let gpus = [
                ("Apple", "Apple Inc.", "Apple M2"),
                ("Apple", "Apple Inc.", "Apple M3"),
                ("Apple", "Apple Inc.", "Apple M3 Pro"),
            ];
            let (vendor, webgl_vendor, renderer) = *pick(&gpus, rng);
            GraphicsProfile {
                gpu_vendor: vendor.to_owned(),
                webgl_vendor: webgl_vendor.to_owned(),
                webgl_renderer: renderer.to_owned(),
            }
        }
        (OsFamily::MacOs, CpuArch::X86_64) => {
            let gpus = [
                (
                    "AMD",
                    "ATI Technologies Inc.",
                    "AMD Radeon Pro 5500M OpenGL Engine",
                ),
                ("Intel", "Intel Inc.", "Intel(R) Iris(TM) Plus Graphics 655"),
            ];
            let (vendor, webgl_vendor, renderer) = *pick(&gpus, rng);
            GraphicsProfile {
                gpu_vendor: vendor.to_owned(),
                webgl_vendor: webgl_vendor.to_owned(),
                webgl_renderer: renderer.to_owned(),
            }
        }
        (OsFamily::Linux, _) => {
            let gpus = [
                (
                    "Intel",
                    "Intel",
                    "Mesa Intel(R) UHD Graphics 770 (ADL-S GT1)",
                ),
                (
                    "AMD",
                    "AMD",
                    "AMD Radeon RX 6600 (radeonsi, navi23, LLVM 17.0.6, DRM 3.57)",
                ),
                (
                    "NVIDIA",
                    "NVIDIA Corporation",
                    "NVIDIA GeForce RTX 3070/PCIe/SSE2",
                ),
            ];
            let (vendor, webgl_vendor, renderer) = *pick(&gpus, rng);
            GraphicsProfile {
                gpu_vendor: vendor.to_owned(),
                webgl_vendor: webgl_vendor.to_owned(),
                webgl_renderer: renderer.to_owned(),
            }
        }
    }
}

fn synthesize_fonts(os: OsFamily, rng: &mut ChaCha8Rng) -> Vec<String> {
    let base: &[&str] = match os {
        OsFamily::Windows => &[
            "Segoe UI",
            "Arial",
            "Calibri",
            "Consolas",
            "Tahoma",
            "Times New Roman",
            "Verdana",
        ],
        OsFamily::MacOs => &[
            "SF Pro Text",
            "Helvetica Neue",
            "Menlo",
            "Avenir Next",
            "Geneva",
            "Times",
            "Apple Color Emoji",
        ],
        OsFamily::Linux => &[
            "DejaVu Sans",
            "Liberation Sans",
            "Ubuntu",
            "Noto Sans",
            "DejaVu Sans Mono",
            "Liberation Serif",
        ],
    };
    let mut selected: Vec<String> = base.iter().map(|s| (*s).to_owned()).collect();
    // Deterministically include optional OS-appropriate secondary font.
    let optional: &[&str] = match os {
        OsFamily::Windows => &["Cambria", "Georgia", "Trebuchet MS"],
        OsFamily::MacOs => &["Optima", "Futura", "Baskerville"],
        OsFamily::Linux => &["Cantarell", "FreeSans", "Droid Sans"],
    };
    selected.push((*pick(optional, rng)).to_owned());
    selected
}

fn synthesize_browser(
    engine: EngineFamily,
    os: &OsProfile,
    rng: &mut ChaCha8Rng,
) -> BrowserProfile {
    let os_ua_token = match os.family {
        OsFamily::Windows => "Windows NT 10.0; Win64; x64",
        OsFamily::MacOs => "Macintosh; Intel Mac OS X 10_15_7",
        OsFamily::Linux => "X11; Linux x86_64",
    };

    match engine {
        EngineFamily::Chromium => {
            let majors = [128_u32, 129, 130, 131];
            let major = *pick(&majors, rng);
            let ch_platform = match os.family {
                OsFamily::Windows => "\"Windows\"",
                OsFamily::MacOs => "\"macOS\"",
                OsFamily::Linux => "\"Linux\"",
            };
            BrowserProfile {
                major_version: major,
                user_agent: format!(
                    "Mozilla/5.0 ({os_ua_token}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
                ),
                client_hints: Some(ClientHints {
                    sec_ch_ua: format!(
                        "\"Chromium\";v=\"{major}\", \"Google Chrome\";v=\"{major}\", \"Not=A?Brand\";v=\"99\""
                    ),
                    sec_ch_ua_platform: ch_platform.to_owned(),
                    sec_ch_ua_mobile: false,
                }),
                extension_manifest_version: 3,
                gecko_extension_id: None,
            }
        }
        EngineFamily::Gecko => {
            let majors = [128_u32, 130, 131, 132];
            let major = *pick(&majors, rng);
            let gecko_os_token = match os.family {
                OsFamily::Windows => "Windows NT 10.0; Win64; x64",
                OsFamily::MacOs => "Macintosh; Intel Mac OS X 10.15",
                OsFamily::Linux => "X11; Linux x86_64",
            };
            BrowserProfile {
                major_version: major,
                user_agent: format!(
                    "Mozilla/5.0 ({gecko_os_token}; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"
                ),
                // Gecko does NOT emit Chromium Sec-CH-UA client hints.
                client_hints: None,
                extension_manifest_version: 3,
                gecko_extension_id: Some("vesper-runtime@vesper.local".to_owned()),
            }
        }
    }
}

fn synthesize_hardware(os: OsFamily, rng: &mut ChaCha8Rng) -> HardwareProfile {
    let cores_pool = [4_u8, 8, 12, 16];
    let mem_pool = [8_u8, 16, 32];
    let (viewports, dprs): (&[(u32, u32)], &[f64]) = match os {
        OsFamily::MacOs => (
            &[(1440, 900), (1512, 982), (1728, 1117), (1920, 1080)],
            &[2.0],
        ),
        OsFamily::Windows => (
            &[(1366, 768), (1536, 864), (1920, 1080), (2560, 1440)],
            &[1.0, 1.25, 1.5],
        ),
        OsFamily::Linux => (
            &[(1366, 768), (1600, 900), (1920, 1080), (2560, 1440)],
            &[1.0, 1.25],
        ),
    };
    let (viewport_width, viewport_height) = *pick(viewports, rng);
    HardwareProfile {
        cpu_cores: *pick(&cores_pool, rng),
        device_memory_gb: *pick(&mem_pool, rng),
        viewport_width,
        viewport_height,
        device_scale_factor: *pick(dprs, rng),
    }
}

fn synthesize_locale_and_network(proxy_geo: Option<&ProxyGeo>) -> (LocaleEnv, NetworkPolicy) {
    match proxy_geo {
        Some(geo) => (
            LocaleEnv {
                timezone: geo.expected_timezone.clone(),
                locale: geo.expected_locale.clone(),
                accept_language: geo.expected_accept_language.clone(),
            },
            NetworkPolicy {
                webrtc_policy: WebRtcPolicy::DisableNonProxiedUdp,
            },
        ),
        None => (
            LocaleEnv {
                timezone: "UTC".to_owned(),
                locale: "en-US".to_owned(),
                accept_language: "en-US,en;q=0.9".to_owned(),
            },
            NetworkPolicy {
                webrtc_policy: WebRtcPolicy::DefaultPublicInterfaceOnly,
            },
        ),
    }
}

fn synthesize_tls(engine: EngineFamily) -> TlsProfile {
    match engine {
        EngineFamily::Chromium => TlsProfile {
            ja4_fingerprint: "t13d1516h2_8daaf6152771_b0da82dd1658".to_owned(),
            alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
        },
        EngineFamily::Gecko => TlsProfile {
            ja4_fingerprint: "t13d1715h2_5b57614c22b0_5c2c66f702b0".to_owned(),
            alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
        },
    }
}

// ---------------------------------------------------------------------------
// Hard Compatibility Matrix & Policy Invariant Validator
// ---------------------------------------------------------------------------

const MACOS_EXCLUSIVE_FONTS: &[&str] = &[
    "san francisco",
    "sf pro",
    "sf pro text",
    "sf pro display",
    "helvetica neue",
    "menlo",
    "apple color emoji",
    "coretext",
];

const WINDOWS_EXCLUSIVE_FONTS: &[&str] =
    &["segoe ui", "calibri", "consolas", "directwrite", "cambria"];

/// Validates a [`Persona`] against the hard compatibility matrix and optional [`ProxyGeo`].
///
/// Never silently coerces invalid values; returns all detected [`PolicyViolation`]s.
pub fn validate_persona(
    persona: &Persona,
    proxy_geo: Option<&ProxyGeo>,
) -> Result<(), DomainError> {
    let mut violations = Vec::new();

    if persona.schema_version != SCHEMA_VERSION_V1 {
        violations.push(PolicyViolation::new(
            ViolationCode::UnsupportedSchemaVersion,
            "schema_version",
            format!(
                "expected schema_version {SCHEMA_VERSION_V1}, got {}",
                persona.schema_version
            ),
        ));
    }

    if persona.profile_id.get_version_num() != 7 {
        violations.push(PolicyViolation::new(
            ViolationCode::InvalidUuidVersion,
            "profile_id",
            format!(
                "profile_id must be UUIDv7, got version {}",
                persona.profile_id.get_version_num()
            ),
        ));
    }

    validate_os_and_graphics(persona, &mut violations);
    validate_fonts(persona, &mut violations);
    validate_engine_semantics(persona, &mut violations);
    validate_hardware(persona, &mut violations);
    validate_tls(persona, &mut violations);

    if let Some(geo) = proxy_geo {
        validate_proxy_geo_alignment(persona, geo, &mut violations);
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(DomainError::PersonaPolicyViolation { violations })
    }
}

fn validate_os_and_graphics(persona: &Persona, violations: &mut Vec<PolicyViolation>) {
    let renderer_lower = persona.graphics.webgl_renderer.to_ascii_lowercase();
    let vendor_lower = persona.graphics.gpu_vendor.to_ascii_lowercase();
    let webgl_vendor_lower = persona.graphics.webgl_vendor.to_ascii_lowercase();

    match persona.os.family {
        OsFamily::Windows => {
            if persona.os.platform != "Win32" {
                violations.push(PolicyViolation::new(
                    ViolationCode::OsPlatformMismatch,
                    "os.platform",
                    format!(
                        "windows requires platform 'Win32', got '{}'",
                        persona.os.platform
                    ),
                ));
            }
            if !persona.os.kernel.contains("Windows NT") {
                violations.push(PolicyViolation::new(
                    ViolationCode::OsPlatformMismatch,
                    "os.kernel",
                    format!(
                        "windows requires Windows NT kernel, got '{}'",
                        persona.os.kernel
                    ),
                ));
            }
            if renderer_lower.contains("apple")
                || vendor_lower.contains("apple")
                || webgl_vendor_lower.contains("apple")
                || renderer_lower.contains("mesa")
            {
                violations.push(PolicyViolation::new(
                    ViolationCode::OsGpuMismatch,
                    "graphics.webgl_renderer",
                    format!(
                        "windows persona cannot expose Apple or Mesa GPU strings: '{}'",
                        persona.graphics.webgl_renderer
                    ),
                ));
            }
            if !persona.browser.user_agent.contains("Windows NT") {
                violations.push(PolicyViolation::new(
                    ViolationCode::EngineUserAgentMismatch,
                    "browser.user_agent",
                    "windows persona user_agent must contain 'Windows NT'",
                ));
            }
        }
        OsFamily::MacOs => {
            if persona.os.platform != "MacIntel" {
                violations.push(PolicyViolation::new(
                    ViolationCode::OsPlatformMismatch,
                    "os.platform",
                    format!(
                        "macos requires navigator.platform 'MacIntel', got '{}'",
                        persona.os.platform
                    ),
                ));
            }
            if !persona.os.kernel.contains("Darwin") {
                violations.push(PolicyViolation::new(
                    ViolationCode::OsPlatformMismatch,
                    "os.kernel",
                    format!("macos requires Darwin kernel, got '{}'", persona.os.kernel),
                ));
            }
            if renderer_lower.contains("direct3d")
                || renderer_lower.contains("d3d11")
                || renderer_lower.contains("mesa")
            {
                violations.push(PolicyViolation::new(
                    ViolationCode::OsGpuMismatch,
                    "graphics.webgl_renderer",
                    format!(
                        "macos persona cannot expose Direct3D or Mesa GPU renderer: '{}'",
                        persona.graphics.webgl_renderer
                    ),
                ));
            }
            if persona.os.architecture == CpuArch::X86_64 && renderer_lower.contains("apple m") {
                violations.push(PolicyViolation::new(
                    ViolationCode::OsArchitectureMismatch,
                    "graphics.webgl_renderer",
                    "x86_64 macos cannot expose Apple Silicon M-series GPU",
                ));
            }
            if !persona
                .browser
                .user_agent
                .contains("Macintosh; Intel Mac OS X")
            {
                violations.push(PolicyViolation::new(
                    ViolationCode::EngineUserAgentMismatch,
                    "browser.user_agent",
                    "macos persona user_agent must contain 'Macintosh; Intel Mac OS X'",
                ));
            }
        }
        OsFamily::Linux => {
            if !persona.os.platform.starts_with("Linux") {
                violations.push(PolicyViolation::new(
                    ViolationCode::OsPlatformMismatch,
                    "os.platform",
                    format!(
                        "linux requires platform starting with 'Linux', got '{}'",
                        persona.os.platform
                    ),
                ));
            }
            if !persona.os.kernel.contains("Linux") {
                violations.push(PolicyViolation::new(
                    ViolationCode::OsPlatformMismatch,
                    "os.kernel",
                    format!("linux requires Linux kernel, got '{}'", persona.os.kernel),
                ));
            }
            if renderer_lower.contains("apple")
                || vendor_lower.contains("apple")
                || renderer_lower.contains("direct3d")
                || renderer_lower.contains("d3d11")
            {
                violations.push(PolicyViolation::new(
                    ViolationCode::OsGpuMismatch,
                    "graphics.webgl_renderer",
                    format!(
                        "linux persona cannot expose Apple or Direct3D GPU renderer: '{}'",
                        persona.graphics.webgl_renderer
                    ),
                ));
            }
            if !persona.browser.user_agent.contains("Linux") {
                violations.push(PolicyViolation::new(
                    ViolationCode::EngineUserAgentMismatch,
                    "browser.user_agent",
                    "linux persona user_agent must contain 'Linux'",
                ));
            }
        }
    }
}

fn validate_fonts(persona: &Persona, violations: &mut Vec<PolicyViolation>) {
    let unique_fonts: BTreeSet<String> = persona
        .fonts
        .iter()
        .map(|f| f.trim().to_ascii_lowercase())
        .filter(|f| !f.is_empty())
        .collect();

    if unique_fonts.len() < 3 || unique_fonts.len() != persona.fonts.len() {
        violations.push(PolicyViolation::new(
            ViolationCode::DuplicateOrInsufficientFonts,
            "fonts",
            "persona must specify at least 3 unique non-empty fonts",
        ));
    }

    for font in &persona.fonts {
        let lower = font.to_ascii_lowercase();
        match persona.os.family {
            OsFamily::Windows => {
                if MACOS_EXCLUSIVE_FONTS.iter().any(|m| lower.contains(m)) {
                    violations.push(PolicyViolation::new(
                        ViolationCode::OsFontMismatch,
                        "fonts",
                        format!("windows persona disallows macOS/CoreText font '{font}'"),
                    ));
                }
            }
            OsFamily::MacOs => {
                if WINDOWS_EXCLUSIVE_FONTS.iter().any(|w| lower.contains(w)) {
                    violations.push(PolicyViolation::new(
                        ViolationCode::OsFontMismatch,
                        "fonts",
                        format!("macos persona disallows Windows/DirectWrite font '{font}'"),
                    ));
                }
            }
            OsFamily::Linux => {
                if MACOS_EXCLUSIVE_FONTS.iter().any(|m| lower.contains(m))
                    || WINDOWS_EXCLUSIVE_FONTS.iter().any(|w| lower.contains(w))
                {
                    violations.push(PolicyViolation::new(
                        ViolationCode::OsFontMismatch,
                        "fonts",
                        format!("linux persona disallows proprietary macOS/Windows font '{font}'"),
                    ));
                }
            }
        }
    }
}

fn validate_engine_semantics(persona: &Persona, violations: &mut Vec<PolicyViolation>) {
    let ua = &persona.browser.user_agent;
    let major_str = persona.browser.major_version.to_string();

    match persona.engine_family {
        EngineFamily::Chromium => {
            if !ua.contains("AppleWebKit/537.36") || !ua.contains(&format!("Chrome/{major_str}.")) {
                violations.push(PolicyViolation::new(
                    ViolationCode::EngineUserAgentMismatch,
                    "browser.user_agent",
                    format!("chromium UA must contain AppleWebKit/537.36 and Chrome/{major_str}."),
                ));
            }
            if ua.contains("Firefox/") {
                violations.push(PolicyViolation::new(
                    ViolationCode::EngineUserAgentMismatch,
                    "browser.user_agent",
                    "chromium UA cannot contain Firefox token",
                ));
            }
            match &persona.browser.client_hints {
                None => violations.push(PolicyViolation::new(
                    ViolationCode::EngineClientHintsMismatch,
                    "browser.client_hints",
                    "chromium persona requires Sec-CH-UA client_hints",
                )),
                Some(ch) => {
                    if !ch.sec_ch_ua.contains(&format!("v=\"{major_str}\"")) {
                        violations.push(PolicyViolation::new(
                            ViolationCode::EngineClientHintsMismatch,
                            "browser.client_hints.sec_ch_ua",
                            format!(
                                "sec_ch_ua version must match browser major_version {major_str}"
                            ),
                        ));
                    }
                    let expected_platform = match persona.os.family {
                        OsFamily::Windows => "\"Windows\"",
                        OsFamily::MacOs => "\"macOS\"",
                        OsFamily::Linux => "\"Linux\"",
                    };
                    if ch.sec_ch_ua_platform != expected_platform {
                        violations.push(PolicyViolation::new(
                            ViolationCode::EngineClientHintsMismatch,
                            "browser.client_hints.sec_ch_ua_platform",
                            format!(
                                "expected sec_ch_ua_platform {expected_platform}, got {}",
                                ch.sec_ch_ua_platform
                            ),
                        ));
                    }
                }
            }
            if persona.browser.extension_manifest_version != 3 {
                violations.push(PolicyViolation::new(
                    ViolationCode::EngineExtensionPolicyMismatch,
                    "browser.extension_manifest_version",
                    "chromium requires WebExtension manifest_version 3",
                ));
            }
            if persona.browser.gecko_extension_id.is_some() {
                violations.push(PolicyViolation::new(
                    ViolationCode::EngineExtensionPolicyMismatch,
                    "browser.gecko_extension_id",
                    "chromium persona must not define gecko_extension_id",
                ));
            }
        }
        EngineFamily::Gecko => {
            if !ua.contains("Gecko/20100101") || !ua.contains(&format!("Firefox/{major_str}.")) {
                violations.push(PolicyViolation::new(
                    ViolationCode::EngineUserAgentMismatch,
                    "browser.user_agent",
                    format!("gecko UA must contain Gecko/20100101 and Firefox/{major_str}."),
                ));
            }
            if ua.contains("Chrome/") || ua.contains("AppleWebKit/") {
                violations.push(PolicyViolation::new(
                    ViolationCode::EngineUserAgentMismatch,
                    "browser.user_agent",
                    "gecko UA cannot contain Chromium/AppleWebKit tokens",
                ));
            }
            if persona.browser.client_hints.is_some() {
                violations.push(PolicyViolation::new(
                    ViolationCode::EngineClientHintsMismatch,
                    "browser.client_hints",
                    "gecko does not emit Chromium Sec-CH-UA client_hints; must be null",
                ));
            }
            if !matches!(persona.browser.extension_manifest_version, 2 | 3) {
                violations.push(PolicyViolation::new(
                    ViolationCode::EngineExtensionPolicyMismatch,
                    "browser.extension_manifest_version",
                    "gecko requires WebExtension manifest_version 2 or 3",
                ));
            }
            if persona
                .browser
                .gecko_extension_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                violations.push(PolicyViolation::new(
                    ViolationCode::EngineExtensionPolicyMismatch,
                    "browser.gecko_extension_id",
                    "gecko persona requires a non-empty browser_specific_settings gecko_extension_id",
                ));
            }
        }
    }
}

fn validate_hardware(persona: &Persona, violations: &mut Vec<PolicyViolation>) {
    let hw = &persona.hardware;
    if !(2..=64).contains(&hw.cpu_cores) {
        violations.push(PolicyViolation::new(
            ViolationCode::InvalidHardwareSpec,
            "hardware.cpu_cores",
            format!("cpu_cores must be within 2..=64, got {}", hw.cpu_cores),
        ));
    }
    if !matches!(hw.device_memory_gb, 4 | 8 | 16 | 32) {
        violations.push(PolicyViolation::new(
            ViolationCode::InvalidHardwareSpec,
            "hardware.device_memory_gb",
            format!(
                "device_memory_gb must be one of 4, 8, 16, 32; got {}",
                hw.device_memory_gb
            ),
        ));
    }
    if !(800..=3840).contains(&hw.viewport_width) || !(600..=2160).contains(&hw.viewport_height) {
        violations.push(PolicyViolation::new(
            ViolationCode::InvalidHardwareSpec,
            "hardware.viewport",
            format!(
                "viewport {}x{} outside realistic bounds",
                hw.viewport_width, hw.viewport_height
            ),
        ));
    }
    if !hw.device_scale_factor.is_finite() || !(1.0..=3.0).contains(&hw.device_scale_factor) {
        violations.push(PolicyViolation::new(
            ViolationCode::InvalidHardwareSpec,
            "hardware.device_scale_factor",
            format!("invalid device_scale_factor {}", hw.device_scale_factor),
        ));
    }
}

fn validate_tls(persona: &Persona, violations: &mut Vec<PolicyViolation>) {
    if persona.tls_profile.alpn.is_empty() {
        violations.push(PolicyViolation::new(
            ViolationCode::EngineTlsProfileMismatch,
            "tls_profile.alpn",
            "alpn list must not be empty",
        ));
    }
    let expected_prefix = match persona.engine_family {
        EngineFamily::Chromium => "t13d1516h2_",
        EngineFamily::Gecko => "t13d1715h2_",
    };
    if !persona
        .tls_profile
        .ja4_fingerprint
        .starts_with(expected_prefix)
    {
        violations.push(PolicyViolation::new(
            ViolationCode::EngineTlsProfileMismatch,
            "tls_profile.ja4_fingerprint",
            format!(
                "JA4 fingerprint '{}' does not match {} prefix '{expected_prefix}'",
                persona.tls_profile.ja4_fingerprint, persona.engine_family
            ),
        ));
    }
}

fn validate_proxy_geo_alignment(
    persona: &Persona,
    geo: &ProxyGeo,
    violations: &mut Vec<PolicyViolation>,
) {
    if persona.locale_env.timezone != geo.expected_timezone {
        violations.push(PolicyViolation::new(
            ViolationCode::ProxyTimezoneMismatch,
            "locale_env.timezone",
            format!(
                "timezone '{}' mismatches proxy geo expected '{}'",
                persona.locale_env.timezone, geo.expected_timezone
            ),
        ));
    }
    if persona.locale_env.locale != geo.expected_locale {
        violations.push(PolicyViolation::new(
            ViolationCode::ProxyLocaleMismatch,
            "locale_env.locale",
            format!(
                "locale '{}' mismatches proxy geo expected '{}'",
                persona.locale_env.locale, geo.expected_locale
            ),
        ));
    }
    if persona.locale_env.accept_language != geo.expected_accept_language {
        violations.push(PolicyViolation::new(
            ViolationCode::ProxyAcceptLanguageMismatch,
            "locale_env.accept_language",
            format!(
                "accept_language '{}' mismatches proxy geo expected '{}'",
                persona.locale_env.accept_language, geo.expected_accept_language
            ),
        ));
    }
    if matches!(
        persona.network_policy.webrtc_policy,
        WebRtcPolicy::Unrestricted | WebRtcPolicy::DefaultPublicInterfaceOnly
    ) {
        violations.push(PolicyViolation::new(
            ViolationCode::ProxyWebRtcLeakRisk,
            "network_policy.webrtc_policy",
            "proxied persona must enforce disable_non_proxied_udp or proxy_only WebRTC policy",
        ));
    }
}
