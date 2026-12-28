pub use synvoid_config::limits::BlocklistLimitsConfig as DenyListLimitsConfig;
pub use synvoid_config::main_config::MainConfig;
pub use synvoid_config::*;

// Provide 'main' submodule for compatibility with existing imports
pub mod main {
    pub use synvoid_config::main_config::MainConfig;
}

// Provide 'site' submodule for compatibility
pub mod site {
    pub use synvoid_config::site::proxy::BodyBufferingPolicy;
    pub use synvoid_config::site::*;
}

pub mod dns {
    pub use synvoid_config::dns::*;
}

pub mod protection {
    pub use synvoid_config::protection::*;
}

pub mod traffic {
    pub use synvoid_config::traffic::*;
}
